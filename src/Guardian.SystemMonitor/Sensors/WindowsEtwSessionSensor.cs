using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Guardian.Contracts.Common;
using Guardian.Contracts.System;
using Guardian.SystemMonitor.Configuration;
using Guardian.SystemMonitor.Detection;
using Guardian.SystemMonitor.Events;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Guardian.SystemMonitor.Sensors;

/// <summary>
/// Consommateur ETW temps réel natif Windows abonné au fournisseur noyau <c>Microsoft-Windows-Kernel-Process</c>
/// (<c>WINEVENT_KEYWORD_PROCESS</c> uniquement) via <c>advapi32.dll</c>, avec basculement automatique
/// vers la télémétrie différentielle Win32 lorsque le service n'est pas exécuté avec élévation.
/// </summary>
public sealed class WindowsEtwSessionSensor : IWindowsEtwSessionSensor
{
    /// <summary>
    /// Nom par défaut de la session de trace temps réel Guardian.
    /// </summary>
    public const string DefaultSessionName = "Guardian.ProcessMonitor.Session";

    private static readonly Guid KernelProcessProviderGuid = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    private static readonly Guid GuardianSessionGuid = new("8E2E851A-4D72-4F5B-B3B7-1A2E6F4E7B10");

    private const uint ErrorSuccess = 0;
    private const uint ErrorAccessDenied = 5;
    private const uint ErrorAlreadyExists = 183;

    private const uint WnodeFlagTracedGuid = 0x00020000;
    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint EventTraceControlStop = 1;
    private const uint EventControlCodeEnableProvider = 1;
    private const byte TraceLevelInformation = 4;
    private const ulong KernelProcessKeywordProcessOnly = 0x10UL;

    private const uint ProcessTraceModeRealTime = 0x00000100;
    private const uint ProcessTraceModeEventRecord = 0x10000000;
    private const ushort KernelProcessStartEventId = 1;

    private readonly WindowsEtwCapabilityProbe _capabilityProbe;
    private readonly BoundedSystemEventStore _eventStore;
    private readonly IOptions<SystemMonitorOptions> _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<WindowsEtwSessionSensor> _logger;
    private readonly object _gate = new();

    private readonly EventRecordCallbackDelegate _eventRecordCallbackDelegate;
    private readonly EventTraceBufferCallbackDelegate _bufferCallbackDelegate;

    private IntPtr _sessionPropertiesPtr = IntPtr.Zero;
    private IntPtr _loggerNamePtr = IntPtr.Zero;
    private ulong _sessionHandle;
    private ulong _consumerHandle;
    private Task? _consumerTask;
    private volatile bool _stopRequested;
    private volatile bool _isSessionActive;
    private bool _disposed;
    private EtwCapabilityStatus _status;

    /// <summary>
    /// Initialise le capteur de session ETW temps réel.
    /// </summary>
    /// <param name="capabilityProbe">Sonde d'élévation et de plateforme.</param>
    /// <param name="eventStore">Magasin borné d'événements comportementaux.</param>
    /// <param name="options">Options de surveillance système.</param>
    /// <param name="timeProvider">Horloge injectée.</param>
    /// <param name="logger">Journaliseur structuré.</param>
    public WindowsEtwSessionSensor(
        WindowsEtwCapabilityProbe capabilityProbe,
        BoundedSystemEventStore eventStore,
        IOptions<SystemMonitorOptions> options,
        TimeProvider timeProvider,
        ILogger<WindowsEtwSessionSensor> logger)
    {
        _capabilityProbe = capabilityProbe ?? throw new ArgumentNullException(nameof(capabilityProbe));
        _eventStore = eventStore ?? throw new ArgumentNullException(nameof(eventStore));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        _eventRecordCallbackDelegate = HandleEventRecord;
        _bufferCallbackDelegate = HandleTraceBuffer;
        _status = new EtwCapabilityStatus(
            FeatureAvailabilityStatus.Unavailable,
            CanSubscribeUserModeProviders: false,
            RequiresElevationForFullEtw: false,
            Summary: "ETW session not started.");
    }

    /// <inheritdoc />
    public string SessionName => DefaultSessionName;

    /// <inheritdoc />
    public FeatureAvailabilityStatus Availability => _status.Availability;

    /// <inheritdoc />
    public bool IsSessionActive => _isSessionActive;

    /// <inheritdoc />
    public string StatusSummary => _status.Summary;

    /// <inheritdoc />
    public EtwCapabilityStatus Start()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (_isSessionActive)
            {
                return _status;
            }

            if (!_options.Value.EnableEtwSession)
            {
                _status = new EtwCapabilityStatus(
                    FeatureAvailabilityStatus.Unavailable,
                    CanSubscribeUserModeProviders: false,
                    RequiresElevationForFullEtw: false,
                    Summary: "Real-time ETW session is disabled by configuration; fallback differential polling remains active.");
                return _status;
            }

            var probeStatus = _capabilityProbe.Probe();
            if (probeStatus.Availability != FeatureAvailabilityStatus.Available)
            {
                _status = probeStatus;
                _logger.LogInformation(
                    "Real-time ETW session skipped ({Availability}): {Summary}",
                    probeStatus.Availability,
                    probeStatus.Summary);
                return _status;
            }

            if (!OperatingSystem.IsWindows())
            {
                _status = new EtwCapabilityStatus(
                    FeatureAvailabilityStatus.Unavailable,
                    CanSubscribeUserModeProviders: false,
                    RequiresElevationForFullEtw: false,
                    Summary: "ETW is unavailable on non-Windows platforms.");
                return _status;
            }

            return StartWindowsSessionUnsafe();
        }
    }

    /// <inheritdoc />
    public void Stop()
    {
        Task? consumerToWait;

        lock (_gate)
        {
            _stopRequested = true;
            consumerToWait = _consumerTask;
            StopTraceHandlesUnsafe();
            _consumerTask = null;
            _isSessionActive = false;
        }

        if (consumerToWait is not null)
        {
            try
            {
                consumerToWait.Wait(TimeSpan.FromSeconds(2));
            }
            catch (AggregateException ex)
            {
                _logger.LogDebug(ex, "ETW consumer loop ended cleanly during Stop().");
            }
        }

        lock (_gate)
        {
            FreeNativeBuffersUnsafe();
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        Stop();
    }

    /// <summary>
    /// Construit un événement de cycle de vie processus Guardian à partir d'un enregistrement ETW <c>ProcessStart</c>.
    /// </summary>
    /// <param name="processId">Identifiant PID du nouveau processus.</param>
    /// <param name="parentProcessId">Identifiant PID du processus parent, si disponible.</param>
    /// <param name="imagePath">Chemin ou nom d'image exécuté, si disponible.</param>
    /// <param name="parentProcessName">Nom du processus parent, si disponible.</param>
    /// <param name="timestampUtc">Horodatage UTC de l'observation.</param>
    /// <returns>Événement normalisé prêt à être publié dans <see cref="BoundedSystemEventStore"/>.</returns>
    public static SystemSecurityEventDto BuildProcessStartEvent(
        int processId,
        int? parentProcessId,
        string? imagePath,
        string? parentProcessName,
        DateTimeOffset timestampUtc)
    {
        var normalizedImage = string.IsNullOrWhiteSpace(imagePath) ? null : imagePath.Trim();
        var processName = !string.IsNullOrWhiteSpace(normalizedImage)
            ? Path.GetFileNameWithoutExtension(normalizedImage)
            : $"pid-{processId}";
        if (string.IsNullOrWhiteSpace(processName))
        {
            processName = $"pid-{processId}";
        }

        var (severity, summary, isSuspiciousSpawn) = ProcessActivityTracker.ClassifyProcessCreation(
            processName,
            processId,
            parentProcessId,
            parentProcessName,
            normalizedImage);

        var metadata = new Dictionary<string, string>
        {
            ["collector"] = "ETW",
            ["provider"] = "Microsoft-Windows-Kernel-Process",
            ["suspiciousParentChild"] = isSuspiciousSpawn.ToString()
        };

        if (parentProcessId is { } ppid and > 0)
        {
            metadata["parentPid"] = ppid.ToString();
        }

        if (!string.IsNullOrWhiteSpace(parentProcessName))
        {
            metadata["parentProcess"] = parentProcessName;
        }

        return new SystemSecurityEventDto(
            EventId: Guid.NewGuid(),
            TimestampUtc: timestampUtc,
            Category: SystemEventCategory.ProcessLifecycle,
            Severity: severity,
            Source: "Guardian.SystemMonitor.ETW",
            ProcessId: processId,
            ProcessName: processName,
            Target: normalizedImage,
            Summary: summary,
            Metadata: metadata);
    }

    /// <summary>
    /// Retourne les tailles binaires natives des structures Win32 ETW marshallées pour l'architecture courante.
    /// </summary>
    /// <returns>Tailles en octets des structures ETW natives.</returns>
    public static (int TracePropertiesSize, int TraceLogfileSize, int EventRecordSize) GetNativeStructLayoutSizes() =>
        (Marshal.SizeOf<EventTraceProperties>(),
         Marshal.SizeOf<EventTraceLogfile>(),
         Marshal.SizeOf<EventRecord>());

    private EtwCapabilityStatus StartWindowsSessionUnsafe()
    {
        _stopRequested = false;

        try
        {
            var propsPtr = AllocateSessionProperties(SessionName);
            _sessionPropertiesPtr = propsPtr;

            var startCode = NativeMethods.StartTraceW(out _sessionHandle, SessionName, propsPtr);
            if (startCode == ErrorAlreadyExists)
            {
                NativeMethods.ControlTraceW(0, SessionName, propsPtr, EventTraceControlStop);
                FreeSessionPropertiesOnlyUnsafe();
                propsPtr = AllocateSessionProperties(SessionName);
                _sessionPropertiesPtr = propsPtr;
                startCode = NativeMethods.StartTraceW(out _sessionHandle, SessionName, propsPtr);
            }

            if (startCode == ErrorAccessDenied)
            {
                FreeNativeBuffersUnsafe();
                _status = new EtwCapabilityStatus(
                    FeatureAvailabilityStatus.RequiresElevation,
                    CanSubscribeUserModeProviders: false,
                    RequiresElevationForFullEtw: true,
                    Summary: "ETW kernel-process session returned ERROR_ACCESS_DENIED; falling back to Win32 differential polling.");
                _logger.LogInformation("{Summary}", _status.Summary);
                return _status;
            }

            if (startCode != ErrorSuccess)
            {
                FreeNativeBuffersUnsafe();
                _status = new EtwCapabilityStatus(
                    FeatureAvailabilityStatus.Degraded,
                    CanSubscribeUserModeProviders: false,
                    RequiresElevationForFullEtw: true,
                    Summary: $"StartTraceW returned Win32 code {startCode}; fallback differential sensors remain active.");
                _logger.LogWarning("{Summary}", _status.Summary);
                return _status;
            }

            var providerGuid = KernelProcessProviderGuid;
            var enableCode = NativeMethods.EnableTraceEx2(
                _sessionHandle,
                ref providerGuid,
                EventControlCodeEnableProvider,
                TraceLevelInformation,
                KernelProcessKeywordProcessOnly,
                0,
                0,
                IntPtr.Zero);

            if (enableCode != ErrorSuccess)
            {
                StopTraceHandlesUnsafe();
                FreeNativeBuffersUnsafe();
                _status = new EtwCapabilityStatus(
                    enableCode == ErrorAccessDenied ? FeatureAvailabilityStatus.RequiresElevation : FeatureAvailabilityStatus.Degraded,
                    CanSubscribeUserModeProviders: false,
                    RequiresElevationForFullEtw: true,
                    Summary: $"EnableTraceEx2 failed with Win32 code {enableCode}; fallback sensors remain active.");
                _logger.LogWarning("{Summary}", _status.Summary);
                return _status;
            }

            _loggerNamePtr = Marshal.StringToHGlobalUni(SessionName);
            var logfile = new EventTraceLogfile
            {
                LogFileName = IntPtr.Zero,
                LoggerName = _loggerNamePtr,
                ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord,
                BufferCallback = Marshal.GetFunctionPointerForDelegate(_bufferCallbackDelegate),
                EventRecordCallback = Marshal.GetFunctionPointerForDelegate(_eventRecordCallbackDelegate),
                Context = IntPtr.Zero
            };

            var openHandle = NativeMethods.OpenTraceW(ref logfile);
            if (IsInvalidTraceHandle(openHandle))
            {
                var lastErr = Marshal.GetLastWin32Error();
                StopTraceHandlesUnsafe();
                FreeNativeBuffersUnsafe();
                _status = new EtwCapabilityStatus(
                    FeatureAvailabilityStatus.Degraded,
                    CanSubscribeUserModeProviders: false,
                    RequiresElevationForFullEtw: true,
                    Summary: $"OpenTraceW failed with Win32 error {lastErr}; fallback sensors remain active.");
                _logger.LogWarning("{Summary}", _status.Summary);
                return _status;
            }

            _consumerHandle = openHandle;
            _isSessionActive = true;
            _status = new EtwCapabilityStatus(
                FeatureAvailabilityStatus.Available,
                CanSubscribeUserModeProviders: true,
                RequiresElevationForFullEtw: false,
                Summary: "Real-time Windows ETW session active on Microsoft-Windows-Kernel-Process (process lifecycle only).");

            var handleCopy = openHandle;
            _consumerTask = Task.Factory.StartNew(
                () => RunConsumerLoop(handleCopy),
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);

            _logger.LogInformation("Started real-time Windows ETW session '{SessionName}'.", SessionName);
            return _status;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
        {
            StopTraceHandlesUnsafe();
            FreeNativeBuffersUnsafe();
            _status = new EtwCapabilityStatus(
                FeatureAvailabilityStatus.Unavailable,
                CanSubscribeUserModeProviders: false,
                RequiresElevationForFullEtw: false,
                Summary: $"Native ETW API unavailable ({ex.Message}); fallback differential sensors remain active.");
            _logger.LogWarning(ex, "ETW native API unavailable.");
            return _status;
        }
    }

    private void RunConsumerLoop(ulong traceHandle)
    {
        try
        {
            ulong[] handles = [traceHandle];
            var result = NativeMethods.ProcessTrace(handles, 1, IntPtr.Zero, IntPtr.Zero);
            if (result != ErrorSuccess && !_stopRequested)
            {
                _logger.LogDebug("ProcessTrace exited with Win32 code {Code}.", result);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Real-time ETW consumer loop terminated unexpectedly.");
        }
        finally
        {
            if (!IsInvalidTraceHandle(traceHandle))
            {
                NativeMethods.CloseTrace(traceHandle);
            }

            lock (_gate)
            {
                if (_consumerHandle == traceHandle)
                {
                    _consumerHandle = 0;
                }

                _isSessionActive = false;
            }
        }
    }

    private uint HandleTraceBuffer(IntPtr logfilePtr) => _stopRequested ? 0u : 1u;

    private void HandleEventRecord(IntPtr recordPtr)
    {
        if (_stopRequested || recordPtr == IntPtr.Zero)
        {
            return;
        }

        try
        {
            var record = Marshal.PtrToStructure<EventRecord>(recordPtr);
            if (record.EventHeader.ProviderId != KernelProcessProviderGuid)
            {
                return;
            }

            if (record.EventHeader.EventDescriptor.Id != KernelProcessStartEventId || record.UserData == IntPtr.Zero)
            {
                return;
            }

            if (record.UserDataLength < 4)
            {
                return;
            }

            var childPid = Marshal.ReadInt32(record.UserData, 0);
            if (childPid <= 0)
            {
                return;
            }

            int? parentPid = record.UserDataLength >= 16
                ? Marshal.ReadInt32(record.UserData, 12)
                : record.EventHeader.ProcessId > 0 ? checked((int)record.EventHeader.ProcessId) : null;

            var imagePath = ExtractProcessImagePathSafely(record.UserData, record.UserDataLength);
            var parentName = TryResolveProcessNameSafely(parentPid);
            imagePath ??= TryResolveProcessNameSafely(childPid);

            var evt = BuildProcessStartEvent(
                childPid,
                parentPid,
                imagePath,
                parentName,
                _timeProvider.GetUtcNow());

            _eventStore.Publish(evt);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Skipped malformed ETW kernel-process event record.");
        }
    }

    private static string? ExtractProcessImagePathSafely(IntPtr userData, ushort userDataLength)
    {
        // Format ProcessStart v1/v2: PID(4) + CreateTime(8) + ParentPID(4) + SessionID(4) + Flags/Exit/UniqueKey(>=4) + ImageName(UTF-16Z).
        const int minimumHeaderOffset = 20;
        if (userDataLength <= minimumHeaderOffset + 2)
        {
            return null;
        }

        // Recherche bornée du premier caractère ASCII/Windows imprimable aligné UTF-16LE après les champs numériques fixes.
        var maxBytes = Math.Min((int)userDataLength, 1024);
        var bytes = new byte[maxBytes - minimumHeaderOffset];
        Marshal.Copy(IntPtr.Add(userData, minimumHeaderOffset), bytes, 0, bytes.Length);

        for (var i = 0; i + 4 <= bytes.Length; i += 2)
        {
            var c0 = BitConverter.ToChar(bytes, i);
            var c1 = BitConverter.ToChar(bytes, i + 2);
            if ((c0 == '\\' || char.IsLetter(c0)) && (char.IsLetterOrDigit(c1) || c1 is '\\' or ':'))
            {
                var end = i;
                while (end + 1 < bytes.Length)
                {
                    if (bytes[end] == 0 && bytes[end + 1] == 0)
                    {
                        break;
                    }

                    end += 2;
                }

                if (end > i + 2)
                {
                    var decoded = Encoding.Unicode.GetString(bytes, i, end - i).TrimEnd('\0');
                    if (decoded.Length >= 3)
                    {
                        return decoded;
                    }
                }
            }
        }

        return null;
    }

    private static string? TryResolveProcessNameSafely(int? pid)
    {
        if (pid is not int validPid || validPid <= 0)
        {
            return null;
        }

        try
        {
            using var proc = Process.GetProcessById(validPid);
            return proc.ProcessName;
        }
        catch
        {
            return null;
        }
    }

    private static IntPtr AllocateSessionProperties(string sessionName)
    {
        var propsSize = Marshal.SizeOf<EventTraceProperties>();
        var nameBytes = (sessionName.Length + 1) * 2;
        var extraBytes = Math.Max(nameBytes, 512);
        var totalSize = propsSize + extraBytes;

        var ptr = Marshal.AllocHGlobal(totalSize);
        var zeros = new byte[totalSize];
        Marshal.Copy(zeros, 0, ptr, totalSize);

        var props = new EventTraceProperties
        {
            Wnode = new WnodeHeader
            {
                BufferSize = (uint)totalSize,
                Guid = GuardianSessionGuid,
                ClientContext = 1,
                Flags = WnodeFlagTracedGuid
            },
            BufferSize = 64,
            MinimumBuffers = 2,
            MaximumBuffers = 16,
            LogFileMode = EventTraceRealTimeMode,
            FlushTimer = 1,
            LogFileNameOffset = 0,
            LoggerNameOffset = (uint)propsSize
        };

        Marshal.StructureToPtr(props, ptr, fDeleteOld: false);

        var nameEncoded = Encoding.Unicode.GetBytes(sessionName + '\0');
        Marshal.Copy(nameEncoded, 0, IntPtr.Add(ptr, propsSize), nameEncoded.Length);
        return ptr;
    }

    private void StopTraceHandlesUnsafe()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        if (_sessionHandle != 0 || _sessionPropertiesPtr != IntPtr.Zero)
        {
            var stopProps = _sessionPropertiesPtr != IntPtr.Zero
                ? _sessionPropertiesPtr
                : AllocateSessionProperties(SessionName);

            try
            {
                NativeMethods.ControlTraceW(0, SessionName, stopProps, EventTraceControlStop);
            }
            catch
            {
                // Ignoré lors de la fermeture de session ETW.
            }
            finally
            {
                if (_sessionPropertiesPtr == IntPtr.Zero && stopProps != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(stopProps);
                }
            }

            _sessionHandle = 0;
        }
    }

    private void FreeSessionPropertiesOnlyUnsafe()
    {
        if (_sessionPropertiesPtr != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_sessionPropertiesPtr);
            _sessionPropertiesPtr = IntPtr.Zero;
        }
    }

    private void FreeNativeBuffersUnsafe()
    {
        FreeSessionPropertiesOnlyUnsafe();

        if (_loggerNamePtr != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_loggerNamePtr);
            _loggerNamePtr = IntPtr.Zero;
        }
    }

    private static bool IsInvalidTraceHandle(ulong handle) =>
        handle == 0 || handle == ulong.MaxValue || (IntPtr.Size == 4 && handle == uint.MaxValue);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate void EventRecordCallbackDelegate(IntPtr eventRecord);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate uint EventTraceBufferCallbackDelegate(IntPtr logfile);

    [StructLayout(LayoutKind.Sequential)]
    private struct WnodeHeader
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceProperties
    {
        public WnodeHeader Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceHeader
    {
        public ushort Size;
        public ushort FieldTypeFlags;
        public uint Version;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid Guid;
        public ulong ProcessorTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTrace
    {
        public EventTraceHeader Header;
        public uint InstanceId;
        public uint ParentInstanceId;
        public Guid ParentGuid;
        public IntPtr MofData;
        public uint MofLength;
        public uint ClientContext;
    }

    [StructLayout(LayoutKind.Sequential, Size = 172)]
    private struct TimeZoneInformation
    {
        public int Bias;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TraceLogfileHeader
    {
        public uint BufferSize;
        public uint Version;
        public uint ProviderVersion;
        public uint NumberOfProcessors;
        public long EndTime;
        public uint TimerResolution;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint BuffersWritten;
        public Guid LogInstanceGuid;
        public IntPtr LoggerName;
        public IntPtr LogFileName;
        public TimeZoneInformation TimeZone;
        public long BootTime;
        public long PerfFreq;
        public long StartTime;
        public uint ReservedFlags;
        public uint BuffersLost;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceLogfile
    {
        public IntPtr LogFileName;
        public IntPtr LoggerName;
        public long CurrentTime;
        public uint BuffersRead;
        public uint ProcessTraceMode;
        public EventTrace CurrentEvent;
        public TraceLogfileHeader LogfileHeader;
        public IntPtr BufferCallback;
        public uint BufferSize;
        public uint Filled;
        public uint EventsLost;
        public IntPtr EventRecordCallback;
        public uint IsKernelTrace;
        public IntPtr Context;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventDescriptor
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventHeader
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EventDescriptor EventDescriptor;
        public ulong ProcessorTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventRecord
    {
        public EventHeader EventHeader;
        public uint BufferContext;
        public ushort ExtendedDataCount;
        public ushort UserDataLength;
        public IntPtr ExtendedData;
        public IntPtr UserData;
        public IntPtr UserContext;
    }

    private static class NativeMethods
    {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern uint StartTraceW(out ulong traceHandle, string instanceName, IntPtr properties);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern uint ControlTraceW(ulong traceHandle, string? instanceName, IntPtr properties, uint controlCode);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        public static extern uint EnableTraceEx2(
            ulong traceHandle,
            ref Guid providerId,
            uint controlCode,
            byte level,
            ulong matchAnyKeyword,
            ulong matchAllKeyword,
            uint timeout,
            IntPtr enableParameters);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        public static extern ulong OpenTraceW(ref EventTraceLogfile logfile);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        public static extern uint ProcessTrace(
            [In] ulong[] handleArray,
            uint handleCount,
            IntPtr startTime,
            IntPtr endTime);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        public static extern uint CloseTrace(ulong traceHandle);
    }
}
