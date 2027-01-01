using System.Runtime.InteropServices;
using Lunar.Native.Enums;
using Microsoft.Win32.SafeHandles;

namespace Lunar.Native.PInvoke;

internal static partial class Ntdll
{
    [LibraryImport("ntdll.dll")]
    internal static partial NtStatus RtlCreateUserThread(SafeProcessHandle processHandle, nint securityDescriptor, [MarshalAs(UnmanagedType.Bool)] bool createSuspended, int stackZeroBits, nint stackReserved, nint stackCommit, nint startAddress, nint parameter, out SafeAccessTokenHandle threadHandle, nint clientId);

    // BOOLEAN, so a single byte rather than the four of a Win32 BOOL
    [LibraryImport("ntdll.dll")]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool RtlAddFunctionTable(nint functionTable, int entryCount, nint baseAddress);

    [LibraryImport("ntdll.dll")]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool RtlDeleteFunctionTable(nint functionTable);

    [LibraryImport("ntdll.dll")]
    internal static partial nint RtlGetCurrentPeb();

    [LibraryImport("ntdll.dll")]
    internal static partial int RtlNtStatusToDosError(NtStatus status);
}