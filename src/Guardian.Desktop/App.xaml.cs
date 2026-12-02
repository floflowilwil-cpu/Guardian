using System.Windows;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Services;
using Guardian.Desktop.ViewModels;

namespace Guardian.Desktop;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += (_, args) =>
        {
            AppLog.Write(args.Exception, "Exception UI non interceptée");
            args.Handled = true;
            MessageBox.Show("Une erreur a été interceptée. Guardian reste ouvert. Consultez le journal dans %LOCALAPPDATA%\\Guardian\\guardian-errors.log.",
                "Guardian - erreur", MessageBoxButton.OK, MessageBoxImage.Warning);
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception ex) AppLog.Write(ex, "Exception fatale");
        };
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            AppLog.Write(args.Exception, "Tâche asynchrone non observée");
            args.SetObserved();
        };

        var prefs = UiPreferences.Load();
        ThemeService.Apply(prefs.Theme);
        Loc.SetLanguage(prefs.Language);

        // Branchement principal sur Guardian.Service via IPC Named Pipes authentifié (Guardian.Service.Ipc.v1) :
        // scan, menaces persistées, quarantaine chiffrée, posture Windows, télémétrie et assistant IA local,
        // opérations IA/réseau/mise à jour, et repli local réservé aux fonctions non exposées et à la démonstration.
        IGuardianClient client = new IpcGuardianClient(
            new ScannerGuardianClient(new DemoGuardianClient()));

        var window = new MainWindow { DataContext = new MainViewModel(client) };
        MainWindow = window;
        window.Show();
    }
}
