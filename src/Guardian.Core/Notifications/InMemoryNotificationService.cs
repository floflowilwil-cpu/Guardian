using Guardian.Contracts.Notifications;

namespace Guardian.Core.Notifications;

/// <summary>
/// Implémentation en mémoire, thread-safe et bornée du centre de notifications.
/// </summary>
public sealed class InMemoryNotificationService : INotificationService
{
    private const int MaxTitleLength = 120;
    private const int MaxMessageLength = 500;
    private const int MaxSourceLength = 60;

    private readonly object _gate = new();
    private readonly List<NotificationDto> _items = new();
    private readonly int _capacity;

    /// <summary>
    /// Crée le service avec une capacité maximale d'historique.
    /// </summary>
    /// <param name="capacity">Nombre maximal de notifications conservées (strictement positif).</param>
    public InMemoryNotificationService(int capacity = 200)
    {
        if (capacity <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity), "La capacité doit être strictement positive.");
        }

        _capacity = capacity;
    }

    /// <inheritdoc />
    public event EventHandler<NotificationDto>? NotificationPublished;

    /// <inheritdoc />
    public Task PublishAsync(NotificationDto notification, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(notification);
        cancellationToken.ThrowIfCancellationRequested();

        var stored = notification with
        {
            Title = Clean(notification.Title, MaxTitleLength),
            Message = Clean(notification.Message, MaxMessageLength),
            Source = Clean(notification.Source, MaxSourceLength),
        };

        lock (_gate)
        {
            _items.Insert(0, stored);
            if (_items.Count > _capacity)
            {
                _items.RemoveRange(_capacity, _items.Count - _capacity);
            }
        }

        NotificationPublished?.Invoke(this, stored);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<NotificationDto>> GetRecentAsync(int maxCount, CancellationToken cancellationToken = default)
    {
        if (maxCount <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxCount), "maxCount doit être strictement positif.");
        }

        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            IReadOnlyList<NotificationDto> result = _items.Take(maxCount).ToList();
            return Task.FromResult(result);
        }
    }

    /// <inheritdoc />
    public Task MarkAsReadAsync(Guid id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            var index = _items.FindIndex(n => n.Id == id);
            if (index >= 0)
            {
                _items[index] = _items[index] with { IsRead = true };
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task MarkAllAsReadAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            for (var i = 0; i < _items.Count; i++)
            {
                _items[i] = _items[i] with { IsRead = true };
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task ClearAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            _items.Clear();
        }

        return Task.CompletedTask;
    }

    private static string Clean(string? value, int maxLength)
    {
        var trimmed = (value ?? string.Empty).Trim();
        return trimmed.Length <= maxLength ? trimmed : trimmed[..maxLength];
    }
}
