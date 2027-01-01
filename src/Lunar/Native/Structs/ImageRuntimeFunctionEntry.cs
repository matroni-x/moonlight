using System.Runtime.InteropServices;

namespace Lunar.Native.Structs;

[StructLayout(LayoutKind.Sequential)]
internal readonly struct ImageRuntimeFunctionEntry
{
    internal readonly int BeginAddress;
    internal readonly int EndAddress;
    internal readonly int UnwindInfoAddress;
}
