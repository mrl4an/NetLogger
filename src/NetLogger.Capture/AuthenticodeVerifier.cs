using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using NetLogger.Core;

namespace NetLogger.Capture;

/// <summary>Проверяет встроенную подпись Authenticode. Результат кэшируется, пока файл не изменится.</summary>
public sealed unsafe partial class AuthenticodeVerifier : ISignatureVerifier
{
    // Системные файлы подписаны через каталоги, а приложения Store подписаны пакетом: в самих файлах подписи нет.
    private static readonly string[] TrustedFolders =
    [
        Environment.GetFolderPath(Environment.SpecialFolder.Windows) + @"\System32\",
        Environment.GetFolderPath(Environment.SpecialFolder.Windows) + @"\SysWOW64\",
        Environment.GetFolderPath(Environment.SpecialFolder.Windows) + @"\SystemApps\",
        Environment.GetFolderPath(Environment.SpecialFolder.Windows) + @"\WinSxS\",
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + @"\WindowsApps\"
    ];

    private readonly ConcurrentDictionary<string, (DateTime Modified, bool? Signed)> _cache = new(StringComparer.OrdinalIgnoreCase);

    public bool? IsSigned(string path)
    {
        if (TrustedFolders.Any(f => path.StartsWith(f, StringComparison.OrdinalIgnoreCase))) return true;
        if (!File.Exists(path)) return null;
        var modified = File.GetLastWriteTimeUtc(path);
        if (_cache.TryGetValue(path, out var cached) && cached.Modified == modified) return cached.Signed;
        var signed = Verify(path);
        _cache[path] = (modified, signed);
        return signed;
    }

    private static bool? Verify(string path)
    {
        const uint noUi = 2, chooseFile = 1, actionVerify = 1, actionClose = 2, cacheOnly = 0x1000;
        var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
        fixed (char* name = path)
        {
            var file = new FileInfoData { Size = (uint)sizeof(FileInfoData), Path = name };
            var data = new TrustData
            {
                Size = (uint)sizeof(TrustData), UiChoice = noUi, UnionChoice = chooseFile, File = &file,
                StateAction = actionVerify, ProviderFlags = cacheOnly
            };
            var result = WinVerifyTrust(-1, &action, &data);
            data.StateAction = actionClose;
            WinVerifyTrust(-1, &action, &data);
            return (uint)result switch
            {
                0 => true,
                0x80092003 or 0x80070005 or 0x80070020 => null, // файл не удалось прочитать
                _ => false
            };
        }
    }

    [LibraryImport("wintrust.dll")]
    private static partial int WinVerifyTrust(nint window, Guid* action, TrustData* data);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoData
    {
        public uint Size;
        public char* Path;
        public nint File;
        public Guid* KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public nint PolicyCallbackData;
        public nint SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public FileInfoData* File;
        public uint StateAction;
        public nint StateData;
        public char* UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public nint SignatureSettings;
    }
}
