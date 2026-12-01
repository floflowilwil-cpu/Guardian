using System.Collections.ObjectModel;
using System.Windows.Input;
using Guardian.Contracts.Updates;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Services;

namespace Guardian.Desktop.ViewModels;

public sealed class UpdatesViewModel : ObservableObject, IPage
{
    private readonly IGuardianClient _client;
    private UpdateComponentInfoDto? _selected;
    private string _message = string.Empty;
    private bool _manifestVerified;

    public UpdatesViewModel(IGuardianClient client)
    {
        _client = client;
        CheckCommand = new AsyncRelayCommand(CheckAsync);
        DownloadCommand = new AsyncRelayCommand(DownloadAsync, () => _manifestVerified && Selected?.AvailableVersion is not null);
    }

    public ObservableCollection<UpdateComponentInfoDto> Components { get; } = new();

    public ICommand CheckCommand { get; }

    public ICommand DownloadCommand { get; }

    public UpdateComponentInfoDto? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                System.Windows.Input.CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public bool ManifestVerified { get => _manifestVerified; private set => Set(ref _manifestVerified, value); }

    public string Message { get => _message; private set => Set(ref _message, value); }

    public void Apply(Guardian.Desktop.Models.GuardianSnapshot snapshot)
    {
    }

    private async Task CheckAsync()
    {
        Message = Loc.T("Vérification du manifeste signé…");
        var result = await _client.CheckForUpdatesAsync();
        if (result is null)
        {
            ManifestVerified = false;
            Message = _client.LastError ?? Loc.T("Mises à jour non configurées : définissez Updates:ManifestUri dans le service.");
            return;
        }

        ManifestVerified = result.ManifestVerified;
        Components.Clear();
        foreach (var item in result.Components)
        {
            Components.Add(item);
        }

        Message = result.ManifestVerified
            ? string.Format(Loc.T("Manifeste signé vérifié. {0} composant(s) publié(s)."), Components.Count)
            : result.Error?.Message ?? Loc.T("Le manifeste ou sa signature a été refusé.");
        Selected = Components.FirstOrDefault(item => item.AvailableVersion is not null);
    }

    private async Task DownloadAsync()
    {
        if (!ManifestVerified || Selected is null || Selected.AvailableVersion is null)
        {
            return;
        }

        Message = Loc.T("Téléchargement et vérification du paquet…");
        var result = await _client.DownloadUpdateAsync(Selected);
        Message = result is null
            ? (_client.LastError ?? Loc.T("Le téléchargement signé a échoué."))
            : string.Format(Loc.T("Paquet {0} vérifié et placé en staging. Aucune installation automatique n'a été lancée."), result.Version);
    }
}
