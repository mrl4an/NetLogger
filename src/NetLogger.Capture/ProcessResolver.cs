using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using NetLogger.Core;

namespace NetLogger.Capture;

/// <summary>Имя и путь процесса по PID. Кэш обновляется событиями запуска, поскольку Windows переиспользует PID.</summary>
public sealed partial class ProcessResolver : IProcessResolver
{
    private readonly ConcurrentDictionary<int, ProcessDetails> _cache = new();

    public ProcessDetails Resolve(int processId) => _cache.GetOrAdd(processId, id => Query(id, null));

    /// <summary>Запоминает процесс сразу при запуске: короткоживущий может завершиться до первого обращения.</summary>
    internal void OnProcessStarted(int processId, string imageName) => _cache[processId] = Query(processId, imageName);

    private static ProcessDetails Query(int id, string? knownName)
    {
        if (id is 0 or 4) return new ProcessDetails("System", null);
        var path = QueryPath(id);
        var name = path is not null ? Path.GetFileName(path) : knownName;
        return new ProcessDetails(string.IsNullOrEmpty(name) ? $"PID {id}" : name, path);
    }

    private static unsafe string? QueryPath(int id)
    {
        const uint queryLimitedInformation = 0x1000;
        var handle = OpenProcess(queryLimitedInformation, false, id);
        if (handle == 0) return null;
        try
        {
            var buffer = new char[32768];
            var length = buffer.Length;
            fixed (char* p = buffer)
                return QueryFullProcessImageNameW(handle, 0, p, ref length) ? new string(buffer, 0, length) : null;
        }
        finally { CloseHandle(handle); }
    }

    [LibraryImport("kernel32.dll")]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageNameW(nint process, uint flags, char* name, ref int size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);
}
