using System.ComponentModel;
using System.Diagnostics;
using System.ServiceProcess;

namespace NetLogger.App.Services;

/// <summary>Находит локальную службу PostgreSQL и запускает официальный установщик через winget.</summary>
public static class PostgresInstaller
{
    private const string PackageId = "PostgreSQL.PostgreSQL.18";
    private const string DownloadPage = "https://www.postgresql.org/download/windows/";

    public static (string Name, bool IsRunning)? FindService()
    {
        var services = ServiceController.GetServices();
        try
        {
            return services
                .Where(s => s.ServiceName.StartsWith("postgresql", StringComparison.OrdinalIgnoreCase))
                .Select(s => ((string, bool)?)(s.ServiceName, s.Status == ServiceControllerStatus.Running))
                .OrderByDescending(s => s!.Value.Item2).FirstOrDefault();
        }
        finally
        {
            foreach (var service in services) service.Dispose();
        }
    }

    public static Task StartServiceAsync(string name) => Task.Run(() =>
    {
        using var service = new ServiceController(name);
        service.Start();
        service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
    });

    /// <summary>Открывает мастер установки: пароль пользователь задаёт в нём сам.</summary>
    public static void LaunchInstaller()
    {
        try
        {
            Process.Start(new ProcessStartInfo("winget", $"install --id {PackageId} --exact --source winget --interactive")
                { UseShellExecute = true })?.Dispose();
        }
        catch (Win32Exception) // winget отсутствует
        {
            Process.Start(new ProcessStartInfo(DownloadPage) { UseShellExecute = true })?.Dispose();
        }
    }
}
