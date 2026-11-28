using Guardian.Contracts.Common;
using Guardian.Contracts.Quarantine;
using Guardian.Quarantine;
using Guardian.Service.Configuration;
using Guardian.Windows.Environment;
using Guardian.Windows.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Guardian.Service.Quarantine;

/// <summary>
/// Journal <see cref="IQuarantineJournal"/> à initialisation différée afin d'éviter toute opération disque
/// bloquante lors de la construction du conteneur d'injection de dépendances.
/// </summary>
public sealed class LazyFileQuarantineJournal : IQuarantineJournal
{
    private readonly Func<string> _journalPathFactory;
    private readonly object _gate = new();
    private FileQuarantineJournal? _inner;

    /// <summary>
    /// Initialise le journal différé à partir d'une fabrique de chemin.
    /// </summary>
    /// <param name="journalPathFactory">Fabrique retournant le chemin du fichier journal de quarantaine.</param>
    public LazyFileQuarantineJournal(Func<string> journalPathFactory)
    {
        _journalPathFactory = journalPathFactory ?? throw new ArgumentNullException(nameof(journalPathFactory));
    }

    /// <inheritdoc />
    public void Write(AuditEventDto entry)
    {
        lock (_gate)
        {
            _inner ??= new FileQuarantineJournal(_journalPathFactory());
            _inner.Write(entry);
        }
    }
}

/// <summary>
/// Enveloppe résiliente de <see cref="FileQuarantineService"/> différant la création des répertoires
/// jusqu'au démarrage effectif du travailleur de quarantaine afin que toute indisponibilité disque
/// dégrade proprement <c>Guardian.Quarantine</c> sans faire chuter l'hôte complet.
/// </summary>
public sealed class ResilientQuarantineService : IQuarantineService
{
    private readonly IKeyProtector _keyProtector;
    private readonly IQuarantineJournal _journal;
    private readonly IWindowsPrivilegeInspector _privilegeInspector;
    private readonly IWindowsAclInspector _aclInspector;
    private readonly IOptions<GuardianServiceOptions> _options;
    private readonly ILogger<ResilientQuarantineService> _logger;
    private readonly object _gate = new();

    private FileQuarantineService? _inner;

    /// <summary>
    /// Initialise l'enveloppe résiliente de quarantaine.
    /// </summary>
    /// <param name="keyProtector">Protecteur DPAPI/multi-plateforme.</param>
    /// <param name="journal">Journal d'audit de la quarantaine.</param>
    /// <param name="privilegeInspector">Inspecteur d'environnement et chemins Windows.</param>
    /// <param name="aclInspector">Inspecteur et durcisseur d'ACL NTFS.</param>
    /// <param name="options">Options validées du service.</param>
    /// <param name="logger">Journaliseur structuré.</param>
    public ResilientQuarantineService(
        IKeyProtector keyProtector,
        IQuarantineJournal journal,
        IWindowsPrivilegeInspector privilegeInspector,
        IWindowsAclInspector aclInspector,
        IOptions<GuardianServiceOptions> options,
        ILogger<ResilientQuarantineService> logger)
    {
        _keyProtector = keyProtector ?? throw new ArgumentNullException(nameof(keyProtector));
        _journal = journal ?? throw new ArgumentNullException(nameof(journal));
        _privilegeInspector = privilegeInspector ?? throw new ArgumentNullException(nameof(privilegeInspector));
        _aclInspector = aclInspector ?? throw new ArgumentNullException(nameof(aclInspector));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Tente d'initialiser le stockage réel de quarantaine après durcissement ACL du répertoire cible.
    /// </summary>
    /// <param name="failureReason">Motif lisible en cas d'échec.</param>
    /// <returns><see langword="true"/> si l'instance sous-jacente est prête.</returns>
    public bool TryInitialize(out string? failureReason)
    {
        lock (_gate)
        {
            if (_inner is not null)
            {
                failureReason = null;
                return true;
            }

            try
            {
                var root = QuarantineDirectoryResolver.ResolvePath(_privilegeInspector, _options.Value);
                QuarantineDirectoryResolver.EnsureHardenedDirectory(root, _aclInspector, _logger);
                _inner = new FileQuarantineService(root, _keyProtector, _journal);
                failureReason = null;
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
            {
                _logger.LogError(ex, "Unable to initialize Guardian quarantine store.");
                failureReason = $"Quarantine directory unavailable ({ex.GetType().Name}).";
                return false;
            }
        }
    }

    /// <inheritdoc />
    public Task<QuarantineItem> QuarantineAsync(QuarantineRequest request, CancellationToken cancellationToken = default) =>
        GetInitializedOrThrow().QuarantineAsync(request, cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken cancellationToken = default) =>
        GetInitializedOrThrow().ListAsync(cancellationToken);

    /// <inheritdoc />
    public Task<string> RestoreAsync(Guid id, string? destinationPath = null, CancellationToken cancellationToken = default) =>
        GetInitializedOrThrow().RestoreAsync(id, destinationPath, cancellationToken);

    /// <inheritdoc />
    public Task DeleteAsync(Guid id, CancellationToken cancellationToken = default) =>
        GetInitializedOrThrow().DeleteAsync(id, cancellationToken);

    private FileQuarantineService GetInitializedOrThrow()
    {
        if (TryInitialize(out var reason) && _inner is not null)
        {
            return _inner;
        }

        throw new InvalidOperationException(reason ?? "Quarantine store is unavailable.");
    }
}
