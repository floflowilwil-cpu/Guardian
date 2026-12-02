using Guardian.Contracts.Updates;
using Guardian.Contracts.Ipc;
using Guardian.Updater;

namespace Guardian.Service.Ipc;

/// <summary>Exécute les téléchargements hors de la durée de vie courte d'une requête IPC.</summary>
public sealed class UpdateDownloadJobCoordinator
{
    private const int MaximumRememberedJobs = 32;
    private const int MaximumQueuedOrRunningJobs = 2;
    private readonly IUpdateStagingService _stagingService;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _downloadGate = new(1, 1);
    private readonly object _gate = new();
    private readonly Dictionary<Guid, UpdateDownloadJobDto> _jobs = new();
    private readonly Queue<Guid> _jobOrder = new();

    /// <summary>Initialise le coordinateur de téléchargements en série.</summary>
    /// <param name="stagingService">Service qui vérifie la signature puis le hash du paquet téléchargé.</param>
    /// <param name="timeProvider">Horloge pour les horodatages des tâches.</param>
    public UpdateDownloadJobCoordinator(IUpdateStagingService stagingService, TimeProvider? timeProvider = null)
    {
        _stagingService = stagingService;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Démarre une tâche de téléchargement sans bloquer la requête IPC.</summary>
    /// <param name="request">Composant et version sélectionnés depuis le manifeste vérifié.</param>
    /// <returns>État initial de la tâche.</returns>
    public UpdateDownloadJobDto Start(IpcDownloadUpdatePayload request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var job = new UpdateDownloadJobDto(Guid.NewGuid(), UpdateDownloadJobState.Queued, null, null, _timeProvider.GetUtcNow());
        lock (_gate)
        {
            if (_jobs.Values.Count(existing => existing.State is UpdateDownloadJobState.Queued or UpdateDownloadJobState.Downloading) >= MaximumQueuedOrRunningJobs)
            {
                throw new InvalidOperationException("Too many update downloads are already queued or running.");
            }

            _jobs.Add(job.JobId, job);
            _jobOrder.Enqueue(job.JobId);
            while (_jobOrder.Count > MaximumRememberedJobs)
            {
                _jobs.Remove(_jobOrder.Dequeue());
            }
        }

        _ = RunAsync(job.JobId, request);
        return job;
    }

    /// <summary>Retourne l'état courant d'une tâche récente.</summary>
    /// <param name="jobId">Identifiant de tâche.</param>
    /// <returns>État de la tâche ou <see langword="null"/> si elle est inconnue ou expirée.</returns>
    public UpdateDownloadJobDto? Get(Guid jobId)
    {
        lock (_gate)
        {
            return _jobs.GetValueOrDefault(jobId);
        }
    }

    private async Task RunAsync(Guid jobId, IpcDownloadUpdatePayload request)
    {
        var acquired = false;
        try
        {
            await _downloadGate.WaitAsync().ConfigureAwait(false);
            acquired = true;
            SetState(jobId, UpdateDownloadJobState.Downloading);
            var package = await _stagingService.DownloadAsync(
                request.Kind, request.Name, request.Version).ConfigureAwait(false);
            SetState(jobId, UpdateDownloadJobState.Completed, package);
        }
        catch (Exception exception)
        {
            SetState(jobId, UpdateDownloadJobState.Failed, error: exception.Message);
        }
        finally
        {
            if (acquired)
            {
                _downloadGate.Release();
            }
        }
    }

    private void SetState(Guid jobId, UpdateDownloadJobState state, UpdateStagedPackageDto? package = null, string? error = null)
    {
        lock (_gate)
        {
            if (_jobs.ContainsKey(jobId))
            {
                _jobs[jobId] = new UpdateDownloadJobDto(jobId, state, package, error, _timeProvider.GetUtcNow());
            }
        }
    }
}
