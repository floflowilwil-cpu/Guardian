using System.Buffers.Binary;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using Guardian.Contracts.Common;
using Guardian.Contracts.Data;
using Guardian.Contracts.Health;
using Guardian.Contracts.Ipc;
using Guardian.Contracts.Network;
using Guardian.Contracts.Scanning;
using Guardian.Contracts.System;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Models;
using AssistantResponseDto = Guardian.Contracts.AI.Models.AssistantResponse;
using AuditQuery = Guardian.Contracts.Data.EventQuery;
using ContractQuarantineItem = Guardian.Contracts.Quarantine.QuarantineItem;
using ContractVerdict = Guardian.Contracts.AI.Models.ThreatVerdict;
using PagedAudit = Guardian.Contracts.Data.PagedResult<Guardian.Contracts.Common.AuditEventDto>;

namespace Guardian.Desktop.Services;

/// <summary>
/// Client IPC Named Pipes reliant l'interface WPF <c>Guardian.Desktop</c> au service résident
/// <c>Guardian.Service</c> via les contrats publics de <c>Guardian.Contracts</c>.
/// En l'absence de connexion pour les modules non encore exposés par IPC, délègue proprement
/// au client de repli sans jamais masquer un arrêt du service.
/// </summary>
public sealed class IpcGuardianClient : IGuardianClient
{
    private const int MaxAssistantQueryLength = 4000;
    private static readonly TimeSpan AssistantRequestTimeout = TimeSpan.FromMinutes(5);
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly IGuardianClient _fallback;
    private readonly string _pipeName;
    private readonly TimeSpan _connectTimeout;
    private readonly TimeSpan _requestTimeout;
    private readonly ExclusionStore _exclusions;
    private readonly string _assistantSessionId = Guid.NewGuid().ToString("N");
    private IReadOnlyDictionary<Guid, ThreatItem> _knownThreats = new Dictionary<Guid, ThreatItem>();
    private string? _lastError;
    private volatile bool _serviceConnected;

    /// <summary>
    /// Initialise le client IPC Named Pipes de l'interface desktop.
    /// </summary>
    /// <param name="fallback">Client utilisé pour les modules pas encore exposés via IPC ou lorsque le service est arrêté.</param>
    /// <param name="pipeName">Nom du Named Pipe local (par défaut <see cref="IpcProtocolConstants.DefaultPipeName"/>).</param>
    /// <param name="connectTimeout">Délai maximal d'établissement de connexion au pipe.</param>
    /// <param name="requestTimeout">Délai maximal d'échange d'une requête/réponse IPC.</param>
    /// <param name="exclusions">Magasin d'exclusions locales transmises au service lors des analyses.</param>
    public IpcGuardianClient(
        IGuardianClient fallback,
        string? pipeName = null,
        TimeSpan? connectTimeout = null,
        TimeSpan? requestTimeout = null,
        ExclusionStore? exclusions = null)
    {
        _fallback = fallback ?? throw new ArgumentNullException(nameof(fallback));
        _pipeName = string.IsNullOrWhiteSpace(pipeName) ? IpcProtocolConstants.DefaultPipeName : pipeName;
        _connectTimeout = connectTimeout ?? TimeSpan.FromMilliseconds(800);
        _requestTimeout = requestTimeout ?? TimeSpan.FromSeconds(5);
        _exclusions = exclusions ?? ExclusionStore.Default;
    }

    /// <inheritdoc />
    public bool IsDemo => !_serviceConnected && _fallback.IsDemo;

    /// <inheritdoc />
    public string? LastError => _lastError;

    /// <inheritdoc />
    public async Task<GuardianSnapshot> GetSnapshotAsync(CancellationToken ct = default)
    {
        var fallbackSnapshot = await _fallback.GetSnapshotAsync(ct).ConfigureAwait(false);

        GuardianHealthSnapshot? health;
        try
        {
            var healthResp = await SendCommandAsync(IpcCommandType.GetHealth, null, ct).ConfigureAwait(false);
            if (!healthResp.Success || string.IsNullOrWhiteSpace(healthResp.PayloadJson))
            {
                _serviceConnected = false;
                return BuildDisconnectedSnapshot(fallbackSnapshot);
            }

            health = JsonSerializer.Deserialize<GuardianHealthSnapshot>(healthResp.PayloadJson, JsonOptions);
            if (health is null)
            {
                _serviceConnected = false;
                return BuildDisconnectedSnapshot(fallbackSnapshot);
            }
        }
        catch (Exception ex) when (IsPipeUnavailable(ex, ct))
        {
            _serviceConnected = false;
            return BuildDisconnectedSnapshot(fallbackSnapshot);
        }

        _serviceConnected = true;

        var scanStatus = await TrySendOptionalAsync<IpcScanStatusDto>(IpcCommandType.GetScanStatus, null, ct).ConfigureAwait(false);
        var posture = await TrySendOptionalAsync<WindowsSecurityPostureDto>(IpcCommandType.GetSecurityPosture, null, ct).ConfigureAwait(false);
        var policy = await TrySendOptionalAsync<Guardian.Contracts.Policy.PolicyStatusSnapshot>(
            IpcCommandType.GetPolicyStatus,
            null,
            ct).ConfigureAwait(false);
        var recentEvents = await TrySendOptionalAsync<IReadOnlyList<SystemSecurityEventDto>>(
            IpcCommandType.GetRecentSystemEvents,
            JsonSerializer.Serialize(50, JsonOptions),
            ct).ConfigureAwait(false);
        var connections = await TrySendOptionalAsync<IReadOnlyList<NetworkConnectionDto>>(
            IpcCommandType.GetActiveNetworkConnections,
            null,
            ct).ConfigureAwait(false) ?? [];
        var quarantineContractItems = await TrySendOptionalAsync<IReadOnlyList<ContractQuarantineItem>>(
            IpcCommandType.ListQuarantine,
            null,
            ct).ConfigureAwait(false);
        var persistedThreats = await TrySendOptionalAsync<PagedResult<ThreatRecordDto>>(
            IpcCommandType.GetThreats,
            JsonSerializer.Serialize(new ThreatQuery(Take: 100), JsonOptions),
            ct).ConfigureAwait(false);

        var quarantineUiItems = (quarantineContractItems ?? Array.Empty<ContractQuarantineItem>())
            .Select(ToUiQuarantineItem)
            .ToArray();

        var quarantinedPaths = (quarantineContractItems ?? Array.Empty<ContractQuarantineItem>())
            .Select(i => NormalizePath(i.OriginalPath))
            .Where(p => !string.IsNullOrEmpty(p))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var activeThreatsMap = new Dictionary<Guid, ThreatItem>();
        if (persistedThreats?.Items is { Count: > 0 })
        {
            foreach (var record in persistedThreats.Items)
            {
                if (record.Status != ThreatStatus.Detected)
                {
                    continue;
                }

                var uiThreat = ToThreatItem(record);
                if (!string.IsNullOrEmpty(uiThreat.Path) && quarantinedPaths.Contains(NormalizePath(uiThreat.Path)))
                {
                    continue;
                }

                activeThreatsMap[uiThreat.Id] = uiThreat;
            }
        }

        if (scanStatus?.LastCompletedSummary?.Findings is { } findings)
        {
            foreach (var finding in findings)
            {
                var uiThreat = ToThreatItem(finding);
                if (!string.IsNullOrEmpty(uiThreat.Path) && quarantinedPaths.Contains(NormalizePath(uiThreat.Path)))
                {
                    continue;
                }

                activeThreatsMap[uiThreat.Id] = uiThreat;
            }
        }

        var activeThreats = activeThreatsMap.Values.ToArray();
        _knownThreats = activeThreatsMap;

        var engines = BuildEngineStatuses(health, posture);

        var systemMonitorReport = health.Components.FirstOrDefault(
            c => string.Equals(c.ComponentName, "Guardian.SystemMonitor", StringComparison.OrdinalIgnoreCase));
        var aiReport = health.Components.FirstOrDefault(
            c => string.Equals(c.ComponentName, "Guardian.AI", StringComparison.OrdinalIgnoreCase));

        var overallState = MapHealthStatus(health.OverallStatus);
        var realtimeActive = systemMonitorReport?.Status == GuardianHealthStatus.Healthy;
        var aiActive = aiReport?.Status == GuardianHealthStatus.Healthy;
        var definitionsUpToDate = health.OverallStatus is GuardianHealthStatus.Healthy or GuardianHealthStatus.Degraded;

        var lastCheck = scanStatus?.LastCompletedSummary?.StartedAtUtc.ToLocalTime()
            ?? health.CapturedAtUtc.ToLocalTime().DateTime;

        return new GuardianSnapshot(
            State: overallState,
            AiEngineActive: aiActive,
            DefinitionsUpToDate: definitionsUpToDate,
            RealtimeActive: realtimeActive,
            Engines: engines,
            Threats: activeThreats,
            BlockedThreats: activeThreats.Length + quarantineUiItems.Length,
            Quarantine: quarantineUiItems,
            EventCount: recentEvents?.Count ?? 0,
            ActiveConnections: connections.Count,
            SuspiciousConnections: 0,
            Destinations: BuildDestinations(connections),
            LastCheck: lastCheck,
            SystemInfo: BuildSystemOverview(posture, recentEvents),
            PolicyInfo: policy is null ? null : MapPolicy(policy));
    }

    private static PolicyOverview MapPolicy(Guardian.Contracts.Policy.PolicyStatusSnapshot p) =>
        new(
            p.PolicyVersion,
            (int)p.DefaultAutonomyLevel,
            p.TotalEvaluations,
            p.DeniedCount,
            p.RateLimitedCount,
            p.CircuitBreakerOpen,
            p.ActionsInCurrentWindow,
            p.MaxActionsPerWindow,
            p.WindowSeconds);

    /// <inheritdoc />
    public async Task<bool> StartScanAsync(
        ScanKind kind,
        string? customPath,
        IProgress<ScanProgress> progress,
        CancellationToken ct = default)
    {
        if (kind == ScanKind.Custom && string.IsNullOrWhiteSpace(customPath))
        {
            return false;
        }

        var scope = kind switch
        {
            ScanKind.Full => ScanScope.Full,
            ScanKind.Custom => ScanScope.Custom,
            _ => ScanScope.Quick
        };

        IpcResponse startResp;
        try
        {
            var excludedFolders = _exclusions.Entries.Select(e => e.Path).ToArray();
            var payload = JsonSerializer.Serialize(
                new IpcStartScanPayload(scope, kind == ScanKind.Custom ? customPath : null, excludedFolders),
                JsonOptions);
            startResp = await SendCommandAsync(IpcCommandType.StartScan, payload, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsPipeUnavailable(ex, ct))
        {
            _serviceConnected = false;
            return await _fallback.StartScanAsync(kind, customPath, progress, ct).ConfigureAwait(false);
        }

        _serviceConnected = true;

        if (!startResp.Success)
        {
            return false;
        }

        IpcScanStatusDto? latestStatus = null;

        try
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();

                var statusResp = await SendCommandAsync(IpcCommandType.GetScanStatus, null, ct).ConfigureAwait(false);
                if (statusResp.Success && !string.IsNullOrWhiteSpace(statusResp.PayloadJson))
                {
                    latestStatus = JsonSerializer.Deserialize<IpcScanStatusDto>(statusResp.PayloadJson, JsonOptions);
                }

                if (latestStatus is not null)
                {
                    progress.Report(new ScanProgress(
                        latestStatus.Percent,
                        latestStatus.CurrentPath,
                        latestStatus.FilesProcessed,
                        latestStatus.TotalFiles,
                        latestStatus.FindingsCount,
                        latestStatus.LastCompletedSummary?.FilesSkipped ?? 0));

                    if (!latestStatus.IsRunning)
                    {
                        break;
                    }
                }

                await Task.Delay(150, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            await TryCancelScanQuietlyAsync().ConfigureAwait(false);
            throw;
        }

        if (latestStatus is not null &&
            latestStatus.StatusMessage.Contains("canceled", StringComparison.OrdinalIgnoreCase))
        {
            throw new OperationCanceledException(latestStatus.StatusMessage);
        }

        if (latestStatus is not null &&
            latestStatus.LastCompletedSummary is null &&
            latestStatus.StatusMessage.StartsWith("Scan failed:", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(latestStatus.StatusMessage);
        }

        if (latestStatus?.LastCompletedSummary is { } summary)
        {
            var total = summary.FilesScanned + summary.FilesSkipped;
            progress.Report(new ScanProgress(
                Percent: 100,
                CurrentPath: string.Empty,
                FilesProcessed: total,
                FilesTotal: total,
                ThreatsFound: summary.Findings.Count,
                FilesSkipped: summary.FilesSkipped));
        }

        return true;
    }

    /// <inheritdoc />
    public async Task<bool> QuarantineThreatAsync(Guid threatId, CancellationToken ct = default)
    {
        _lastError = null;

        if (!_knownThreats.TryGetValue(threatId, out var threat) || string.IsNullOrWhiteSpace(threat.Path))
        {
            _lastError = "Menace introuvable : actualisez la liste.";
            return false;
        }

        try
        {
            var payloadJson = JsonSerializer.Serialize(
                new IpcQuarantineFilePayload(
                    FilePath: threat.Path,
                    Reason: string.IsNullOrWhiteSpace(threat.Behavior) ? threat.Name : threat.Behavior,
                    DetectionEngine: "Guardian.Scanner",
                    ThreatName: threat.Name),
                JsonOptions);

            var response = await SendCommandAsync(IpcCommandType.QuarantineFile, payloadJson, ct).ConfigureAwait(false);
            _serviceConnected = true;

            if (!response.Success)
            {
                _lastError = FormatIpcError(response);
                return false;
            }

            return true;
        }
        catch (Exception ex) when (IsPipeUnavailable(ex, ct))
        {
            _serviceConnected = false;
            _lastError = "Le service Guardian est arrêté.";
            return false;
        }
    }

    /// <inheritdoc />
    public Task<bool> RestoreAsync(IEnumerable<Guid> ids, CancellationToken ct = default) =>
        ExecuteQuarantineItemActionAsync(ids, IpcCommandType.RestoreQuarantineItem, ct);

    /// <inheritdoc />
    public Task<bool> DeleteAsync(IEnumerable<Guid> ids, CancellationToken ct = default) =>
        ExecuteQuarantineItemActionAsync(ids, IpcCommandType.DeleteQuarantineItem, ct);

    /// <inheritdoc />
    public async Task<string?> AskAssistantAsync(string prompt, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(prompt))
        {
            return null;
        }

        if (prompt.Length > MaxAssistantQueryLength)
        {
            return Loc.T("Votre question est trop longue (4 000 caractères maximum).");
        }

        try
        {
            var payload = JsonSerializer.Serialize(
                new IpcAskAssistantPayload(
                    Query: prompt.Trim(),
                    SessionId: _assistantSessionId,
                    IncludeRecentSignals: true),
                JsonOptions);

            var response = await SendCommandAsync(IpcCommandType.AskAssistant, payload, ct, AssistantRequestTimeout)
                .ConfigureAwait(false);
            _serviceConnected = true;

            if (!response.Success || string.IsNullOrWhiteSpace(response.PayloadJson))
            {
                return string.IsNullOrWhiteSpace(response.ErrorMessage)
                    ? Loc.T("L'assistant local n'est pas disponible pour le moment.")
                    : response.ErrorMessage;
            }

            var answer = JsonSerializer.Deserialize<AssistantResponseDto>(response.PayloadJson, JsonOptions);
            return answer is null || string.IsNullOrWhiteSpace(answer.ResponseText)
                ? Loc.T("L'assistant local n'est pas disponible pour le moment.")
                : FormatAssistantAnswer(answer);
        }
        catch (Exception ex) when (IsPipeUnavailable(ex, ct))
        {
            // Service arrêté ou injoignable : on retombe sur l'assistant de repli (mode démo signalé par IsDemo).
            _serviceConnected = false;
            return await _fallback.AskAssistantAsync(prompt, ct).ConfigureAwait(false);
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ActivityEvent>> GetRecentActivityAsync(int maxCount, CancellationToken ct = default)
    {
        var query = new AuditQuery(Take: Math.Clamp(maxCount, 1, 200));
        var page = await TrySendOptionalAsync<PagedAudit>(
            IpcCommandType.GetAuditEvents,
            JsonSerializer.Serialize(query, JsonOptions),
            ct).ConfigureAwait(false);

        if (page is null)
        {
            return await _fallback.GetRecentActivityAsync(maxCount, ct).ConfigureAwait(false);
        }

        // Seuls la catégorie, l'action et le résultat sont repris : ni l'acteur, ni la cible, ni les détails.
        return page.Items
            .Select(e => new ActivityEvent(e.TimestampUtc.ToLocalTime().DateTime, e.Category, e.Action, e.Succeeded))
            .ToArray();
    }

    private static string FormatAssistantAnswer(AssistantResponseDto answer)
    {
        var text = new StringBuilder(answer.ResponseText.Trim());

        if (answer.HasSecurityWarning && !string.IsNullOrWhiteSpace(answer.SecurityWarningDetail))
        {
            text.AppendLine().AppendLine().Append(Loc.T("Attention : ")).Append(answer.SecurityWarningDetail.Trim());
        }

        if (answer.RecommendedActions.Count > 0)
        {
            text.AppendLine().AppendLine().AppendLine(Loc.T("Actions recommandées :"));
            foreach (var action in answer.RecommendedActions)
            {
                text.Append("• ").AppendLine(action);
            }
        }

        return text.ToString().TrimEnd();
    }

    public async Task<Guardian.Contracts.AI.Models.EmberDetectionResult?> AnalyzeEmberFileAsync(string filePath, CancellationToken ct = default)
    {
        try
        {
            var payload = JsonSerializer.Serialize(new IpcAnalyzeEmberFilePayload(filePath), JsonOptions);
            var response = await SendCommandAsync(IpcCommandType.AnalyzeEmberFile, payload, ct).ConfigureAwait(false);
            _serviceConnected = true;
            if (!response.Success || string.IsNullOrWhiteSpace(response.PayloadJson))
            {
                _lastError = response.ErrorMessage;
                return null;
            }

            return JsonSerializer.Deserialize<Guardian.Contracts.AI.Models.EmberDetectionResult>(response.PayloadJson, JsonOptions);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) when (IsPipeUnavailable(ex, ct))
        {
            _serviceConnected = false;
            _lastError = "Le service Guardian est injoignable via IPC.";
            return null;
        }
    }

    public async Task<Guardian.Contracts.AI.Models.ThreatGraph?> CorrelateRecentSignalsAsync(CancellationToken ct = default)
    {
        try
        {
            var response = await SendCommandAsync(IpcCommandType.CorrelateRecentSignals, null, ct).ConfigureAwait(false);
            _serviceConnected = true;
            if (!response.Success || string.IsNullOrWhiteSpace(response.PayloadJson))
            {
                _lastError = response.ErrorMessage;
                return null;
            }

            return JsonSerializer.Deserialize<Guardian.Contracts.AI.Models.ThreatGraph>(response.PayloadJson, JsonOptions);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) when (IsPipeUnavailable(ex, ct))
        {
            _serviceConnected = false;
            _lastError = "Le service Guardian est injoignable via IPC.";
            return null;
        }
    }

    public async Task<Guardian.Contracts.Updates.UpdateCheckResultDto?> CheckForUpdatesAsync(CancellationToken ct = default)
    {
        try
        {
            var response = await SendCommandAsync(IpcCommandType.CheckForUpdates, null, ct).ConfigureAwait(false);
            _serviceConnected = true;
            if (!response.Success || string.IsNullOrWhiteSpace(response.PayloadJson))
            {
                _lastError = response.ErrorMessage;
                return null;
            }

            return JsonSerializer.Deserialize<Guardian.Contracts.Updates.UpdateCheckResultDto>(response.PayloadJson, JsonOptions);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) when (IsPipeUnavailable(ex, ct))
        {
            _serviceConnected = false;
            _lastError = "Le service Guardian est injoignable via IPC.";
            return null;
        }
    }

    public async Task<Guardian.Contracts.Updates.UpdateStagedPackageDto?> DownloadUpdateAsync(
        Guardian.Contracts.Updates.UpdateComponentInfoDto component,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(component);
        _lastError = null;
        var payload = JsonSerializer.Serialize(new IpcDownloadUpdatePayload(
            component.Kind, component.Name, component.AvailableVersion ?? string.Empty), JsonOptions);
        IpcResponse response;
        try
        {
            response = await SendCommandAsync(IpcCommandType.DownloadUpdate, payload, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) when (IsPipeUnavailable(ex, ct))
        {
            _serviceConnected = false;
            _lastError = "Le service Guardian est injoignable via IPC.";
            return null;
        }
        _serviceConnected = true;
        if (!response.Success || string.IsNullOrWhiteSpace(response.PayloadJson))
        {
            _lastError = response.ErrorMessage;
            return null;
        }

        var job = JsonSerializer.Deserialize<Guardian.Contracts.Updates.UpdateDownloadJobDto>(response.PayloadJson, JsonOptions);
        if (job is null)
        {
            _lastError = "The update service returned an invalid download job.";
            return null;
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMinutes(15));
        while (job.State is Guardian.Contracts.Updates.UpdateDownloadJobState.Queued or
               Guardian.Contracts.Updates.UpdateDownloadJobState.Downloading)
        {
            await Task.Delay(TimeSpan.FromSeconds(1), deadline.Token).ConfigureAwait(false);
            var pollPayload = JsonSerializer.Serialize(new IpcUpdateDownloadJobPayload(job.JobId), JsonOptions);
            IpcResponse poll;
            try
            {
                poll = await SendCommandAsync(IpcCommandType.GetUpdateDownloadJob, pollPayload, deadline.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                _lastError = "Le délai maximal du téléchargement signé a été dépassé.";
                return null;
            }
            catch (Exception ex) when (IsPipeUnavailable(ex, deadline.Token))
            {
                _serviceConnected = false;
                _lastError = "Le service Guardian est injoignable via IPC.";
                return null;
            }
            if (!poll.Success || string.IsNullOrWhiteSpace(poll.PayloadJson))
            {
                _lastError = poll.ErrorMessage ?? "Could not read update download progress.";
                return null;
            }

            job = JsonSerializer.Deserialize<Guardian.Contracts.Updates.UpdateDownloadJobDto>(poll.PayloadJson, JsonOptions)
                ?? throw new InvalidDataException("The update service returned an invalid download job status.");
        }

        if (job.State != Guardian.Contracts.Updates.UpdateDownloadJobState.Completed || job.Package is null)
        {
            _lastError = job.Error ?? "Signed update download failed.";
            return null;
        }

        return job.Package;
    }

    private static IReadOnlyList<NetworkDestination> BuildDestinations(IReadOnlyList<NetworkConnectionDto> connections)
    {
        var remotes = connections
            .Where(connection => !string.IsNullOrWhiteSpace(connection.RemoteAddress))
            .GroupBy(connection => connection.RemoteAddress!, StringComparer.OrdinalIgnoreCase)
            .Select(group => new { Address = group.Key, Count = group.Count() })
            .OrderByDescending(item => item.Count)
            .ThenBy(item => item.Address, StringComparer.OrdinalIgnoreCase)
            .Take(5)
            .ToArray();
        var total = remotes.Sum(item => item.Count);
        if (total == 0)
        {
            return [];
        }

        return remotes.Select(item => new NetworkDestination(
            item.Address,
            (int)Math.Round(item.Count * 100d / total),
            IsSafe: false)).ToArray();
    }

    private async Task<T?> TrySendOptionalAsync<T>(
        IpcCommandType command,
        string? payloadJson,
        CancellationToken ct)
    {
        try
        {
            var response = await SendCommandAsync(command, payloadJson, ct).ConfigureAwait(false);
            if (!response.Success || string.IsNullOrWhiteSpace(response.PayloadJson))
            {
                return default;
            }

            return JsonSerializer.Deserialize<T>(response.PayloadJson, JsonOptions);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return default;
        }
    }

    private async Task TryCancelScanQuietlyAsync()
    {
        try
        {
            using var cancelTimeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
            _ = await SendCommandAsync(IpcCommandType.CancelScan, null, cancelTimeout.Token).ConfigureAwait(false);
        }
        catch
        {
            // Meilleur effort d'annulation côté service lors de la fermeture UI.
        }
    }

    private async Task<IpcResponse> SendCommandAsync(
        IpcCommandType command,
        string? payloadJson,
        CancellationToken cancellationToken,
        TimeSpan? requestTimeout = null)
    {
        var request = new IpcRequest(
            ProtocolVersion: IpcProtocolConstants.ProtocolVersion,
            RequestId: Guid.NewGuid().ToString("N"),
            Command: command,
            TimestampUtc: DateTimeOffset.UtcNow,
            Nonce: Guid.NewGuid().ToString("N"),
            PayloadJson: payloadJson);

        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectCts.CancelAfter(_connectTimeout);

        await using var client = new NamedPipeClientStream(
            ".",
            _pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous);

        await client.ConnectAsync(connectCts.Token).ConfigureAwait(false);

        using var requestCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        requestCts.CancelAfter(requestTimeout ?? _requestTimeout);

        var requestBytes = JsonSerializer.SerializeToUtf8Bytes(request, JsonOptions);
        await WriteFrameAsync(client, requestBytes, requestCts.Token).ConfigureAwait(false);

        var responseBytes = await ReadFrameAsync(client, requestCts.Token).ConfigureAwait(false);
        return JsonSerializer.Deserialize<IpcResponse>(responseBytes, JsonOptions)
            ?? throw new InvalidDataException("La réponse IPC du service est vide.");
    }

    private static async Task WriteFrameAsync(Stream stream, byte[] payload, CancellationToken cancellationToken)
    {
        if (payload.Length == 0 || payload.Length > IpcProtocolConstants.DefaultMaxMessageBytes)
        {
            throw new InvalidOperationException($"Taille de trame IPC invalide : {payload.Length} octets.");
        }

        var buffer = new byte[sizeof(int) + payload.Length];
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(0, sizeof(int)), payload.Length);
        payload.AsSpan().CopyTo(buffer.AsSpan(sizeof(int)));

        await stream.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > IpcProtocolConstants.DefaultMaxMessageBytes)
        {
            throw new IOException($"Longueur de trame IPC hors limites : {length}.");
        }

        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        return payload;
    }

    private static bool IsPipeUnavailable(Exception ex, CancellationToken callerToken) =>
        !callerToken.IsCancellationRequested &&
        ex is IOException or TimeoutException or UnauthorizedAccessException or OperationCanceledException;

    private static GuardianSnapshot BuildDisconnectedSnapshot(GuardianSnapshot fallbackSnapshot) =>
        new(
            State: ProtectionState.Stopped,
            AiEngineActive: false,
            DefinitionsUpToDate: false,
            RealtimeActive: false,
            Engines: [new EngineStatus("Guardian.Service (IPC Named Pipe)", ProtectionState.Stopped)],
            Threats: Array.Empty<ThreatItem>(),
            BlockedThreats: 0,
            Quarantine: Array.Empty<Models.QuarantineItem>(),
            EventCount: 0,
            ActiveConnections: fallbackSnapshot.ActiveConnections,
            SuspiciousConnections: fallbackSnapshot.SuspiciousConnections,
            Destinations: fallbackSnapshot.Destinations,
            LastCheck: null,
            SystemInfo: fallbackSnapshot.SystemInfo);

    private static IReadOnlyList<EngineStatus> BuildEngineStatuses(
        GuardianHealthSnapshot health,
        WindowsSecurityPostureDto? posture)
    {
        var list = new List<EngineStatus>(health.Components.Count + 4);

        foreach (var component in health.Components)
        {
            var label = component.ComponentName switch
            {
                "Guardian.Service.Host" => "Service Guardian (Hôte)",
                "Guardian.Service.Watchdog" => "Watchdog anti-boucle",
                "Guardian.Service.SelfIntegrity" => "Auto-intégrité (SHA-256 / ACL)",
                "Guardian.SystemMonitor" => "Surveillance système",
                "Guardian.Service.Ipc" => "Serveur IPC (Named Pipe)",
                "Guardian.AI" => "Moteur IA (Guardian.AI)",
                "Guardian.Quarantine" => "Quarantaine chiffrée",
                "Guardian.Data" => "Base locale (SQLite)",
                _ => component.ComponentName
            };

            list.Add(new EngineStatus(label, MapHealthStatus(component.Status)));
        }

        if (posture is not null)
        {
            list.Add(new EngineStatus("Microsoft Defender", MapControlStatus(posture.Defender)));
            list.Add(new EngineStatus("Pare-feu Windows", MapControlStatus(posture.Firewall)));
            list.Add(new EngineStatus("Contrôle UAC", MapControlStatus(posture.Uac)));
            list.Add(new EngineStatus("Protection LSASS", MapControlStatus(posture.LsassProtection)));
        }

        return list;
    }

    private static ProtectionState MapHealthStatus(GuardianHealthStatus status) => status switch
    {
        GuardianHealthStatus.Healthy => ProtectionState.Healthy,
        GuardianHealthStatus.Degraded => ProtectionState.Degraded,
        GuardianHealthStatus.Stopped => ProtectionState.Stopped,
        GuardianHealthStatus.OutOfDate => ProtectionState.OutOfDate,
        _ => ProtectionState.Unknown
    };

    private static ProtectionState MapControlStatus(SecurityControlStatusDto control) =>
        control.IsEnabled switch
        {
            true => ProtectionState.Healthy,
            false => ProtectionState.Stopped,
            null => ProtectionState.Unknown
        };

    /// <summary>Convertit la posture de sécurité Windows et les événements récents du service pour l'écran Système.</summary>
    private static SystemOverview? BuildSystemOverview(
        WindowsSecurityPostureDto? posture,
        IReadOnlyList<SystemSecurityEventDto>? events)
    {
        if (posture is null)
        {
            return null;
        }

        static SecurityControlRow Row(SecurityControlKind kind, SecurityControlStatusDto c) => new(
            kind,
            MapControlStatus(c),
            c.Summary,
            c.Availability == FeatureAvailabilityStatus.RequiresElevation,
            string.IsNullOrWhiteSpace(c.Recommendation) ? null : c.Recommendation);

        var controls = new[]
        {
            Row(SecurityControlKind.Defender, posture.Defender),
            Row(SecurityControlKind.Firewall, posture.Firewall),
            Row(SecurityControlKind.Uac, posture.Uac),
            Row(SecurityControlKind.SecureBoot, posture.SecureBoot),
            Row(SecurityControlKind.Tpm, posture.Tpm),
            Row(SecurityControlKind.VirtualizationSecurity, posture.VirtualizationBasedSecurity),
            Row(SecurityControlKind.CredentialGuard, posture.CredentialGuard),
            Row(SecurityControlKind.Lsass, posture.LsassProtection),
        };

        var rows = (events ?? Array.Empty<SystemSecurityEventDto>())
            .Select(e => new SystemEventRow(
                e.TimestampUtc.ToLocalTime().DateTime,
                MapEventKind(e.Category),
                MapEventLevel(e.Severity),
                e.Source,
                e.ProcessName,
                e.Summary))
            .ToArray();

        return new SystemOverview(
            posture.CapturedAtUtc.ToLocalTime().DateTime,
            posture.OsVersion,
            posture.WindowsEdition,
            MapPrivilege(posture.CurrentPrivilege),
            controls,
            posture.Recommendations,
            rows);
    }

    private static PrivilegeKind MapPrivilege(PrivilegeLevel level) => level switch
    {
        PrivilegeLevel.StandardUser => PrivilegeKind.Standard,
        PrivilegeLevel.Administrator => PrivilegeKind.Administrator,
        PrivilegeLevel.LocalService or PrivilegeLevel.NetworkService or PrivilegeLevel.LocalSystem => PrivilegeKind.System,
        _ => PrivilegeKind.Unknown,
    };

    private static SystemEventKind MapEventKind(SystemEventCategory category) => category switch
    {
        SystemEventCategory.ProcessLifecycle => SystemEventKind.Process,
        SystemEventCategory.RegistryModification => SystemEventKind.Registry,
        SystemEventCategory.PersistenceChange => SystemEventKind.Persistence,
        SystemEventCategory.FileBurstAnomaly => SystemEventKind.FileBurst,
        SystemEventCategory.UsbDeviceEvent => SystemEventKind.Usb,
        SystemEventCategory.InterProcessAccess => SystemEventKind.InterProcess,
        SystemEventCategory.SecurityPostureChange => SystemEventKind.PostureChange,
        _ => SystemEventKind.SelfIntegrity,
    };

    private static EventLevel MapEventLevel(EventSeverity severity) => severity switch
    {
        EventSeverity.Low => EventLevel.Low,
        EventSeverity.Medium => EventLevel.Medium,
        EventSeverity.High => EventLevel.High,
        EventSeverity.Critical => EventLevel.Critical,
        _ => EventLevel.Info,
    };

    private async Task<bool> ExecuteQuarantineItemActionAsync(
        IEnumerable<Guid> ids,
        IpcCommandType command,
        CancellationToken ct)
    {
        _lastError = null;
        var allOk = true;

        foreach (var id in ids)
        {
            try
            {
                var payloadJson = JsonSerializer.Serialize(new IpcQuarantineItemIdPayload(id), JsonOptions);
                var response = await SendCommandAsync(command, payloadJson, ct).ConfigureAwait(false);
                _serviceConnected = true;

                if (!response.Success)
                {
                    _lastError = FormatIpcError(response);
                    allOk = false;
                }
            }
            catch (Exception ex) when (IsPipeUnavailable(ex, ct))
            {
                _serviceConnected = false;
                _lastError = "Le service Guardian est arrêté.";
                return false;
            }
        }

        return allOk;
    }

    private static string FormatIpcError(IpcResponse response)
    {
        if (response.ErrorCode == IpcErrorCode.Unauthorized)
        {
            return "Droits administrateur requis pour restaurer ou supprimer un élément de quarantaine.";
        }

        return string.IsNullOrWhiteSpace(response.ErrorMessage)
            ? $"Le service a refusé la demande ({response.ErrorCode})."
            : response.ErrorMessage;
    }

    private static Models.QuarantineItem ToUiQuarantineItem(ContractQuarantineItem item) => new(
        item.Id,
        string.IsNullOrWhiteSpace(item.ThreatName) ? System.IO.Path.GetFileName(item.OriginalPath) : item.ThreatName,
        item.QuarantinedAtUtc.ToLocalTime(),
        RiskLevel.High);

    private static ThreatItem ToThreatItem(ThreatRecordDto threat) => new(
        ThreatId.From(threat.Sha256, threat.FilePath),
        string.IsNullOrWhiteSpace(threat.DisplayName)
            ? System.IO.Path.GetFileName(threat.FilePath) ?? "Menace détectée"
            : threat.DisplayName,
        threat.Verdict == ContractVerdict.Malicious
            ? RiskLevel.High
            : threat.RiskScore >= 40
                ? RiskLevel.Medium
                : RiskLevel.Low,
        threat.DetectedAtUtc.ToLocalTime().DateTime,
        threat.FilePath ?? string.Empty,
        threat.Evidence.Count > 0
            ? string.Join(" ", threat.Evidence.Select(e => e.Description))
            : $"{threat.DetectionSource} (score {threat.RiskScore}/100)");

    private static string NormalizePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        try
        {
            return System.IO.Path.GetFullPath(path);
        }
        catch
        {
            return path;
        }
    }

    private static ThreatItem ToThreatItem(FileScanResult r) => new(
        ThreatId.From(r.Sha256, r.FilePath),
        r.Signature?.ThreatName ?? System.IO.Path.GetFileName(r.FilePath),
        r.Verdict == ContractVerdict.Malicious ? RiskLevel.High : RiskLevel.Medium,
        r.ScannedAtUtc.ToLocalTime(),
        r.FilePath,
        string.Join(" ", r.Reasons));
}
