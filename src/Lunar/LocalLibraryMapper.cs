using System.ComponentModel;
using System.Diagnostics;
using System.Reflection.PortableExecutable;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Lunar.Extensions;
using Lunar.Helpers;
using Lunar.Native.Enums;
using Lunar.Native.PInvoke;
using Lunar.Native.Structs;
using Lunar.PortableExecutable;
using Lunar.PortableExecutable.Records;

namespace Lunar;

/// <summary>
/// Provides the functionality to map a DLL from disk or memory into the current process
/// </summary>
/// <remarks>
/// This is the in process counterpart of <see cref="LibraryMapper"/>. Because the image is mapped into
/// the caller, the address of any function it exports can be handed back and called directly, which is
/// the one thing the remote mapper cannot offer.
///
/// Two things the remote mapper does are out of reach here, and a DLL that needs either of them has to be
/// mapped into a process with <see cref="LibraryMapper"/> instead:
///
/// Static TLS is not initialised, so <c>thread_local</c> data is not supported.
///
/// C++ exceptions thrown inside the image are not supported either. The unwind tables are registered with
/// <c>RtlAddFunctionTable</c>, which is enough to walk the stack through mapped frames, but a C++ throw
/// also asks <c>RtlPcToFileHeader</c> for the module holding its throw information, and an image that was
/// never added to the loader module list is not found there. The remote mapper gets around this by
/// calling <c>RtlInsertInvertedFunctionTable</c>, an undocumented ntdll routine it locates through
/// downloaded symbols.
///
/// No check is made on where the bytes came from. Mapping an image runs its code, so verify its origin
/// before calling <see cref="MapLibrary"/>, not after.
/// </remarks>
public class LocalLibraryMapper
{
    /// <summary>
    /// The base address of the DLL in the current process
    /// </summary>
    public nint DllBaseAddress { get; private set; }

    private readonly Dictionary<string, nint> _dependencyHandles;
    private readonly Memory<byte> _dllBytes;
    private nint _functionTableAddress;
    private readonly MappingFlags _mappingFlags;
    private readonly PEImage _peImage;
    private readonly Process _process;

    /// <summary>
    /// Initialises an instance of the <see cref="LocalLibraryMapper"/> class with the functionality to map a DLL from memory into the current process
    /// </summary>
    public LocalLibraryMapper(Memory<byte> dllBytes, MappingFlags mappingFlags = MappingFlags.None)
    {
        if (dllBytes.IsEmpty)
        {
            throw new ArgumentException("The provided DLL bytes were empty");
        }

        // The directories of the PE image read from their own copy, so that patching the import address
        // table and applying relocations cannot change what is read back afterwards
        var imageBytes = dllBytes.ToArray();

        _dependencyHandles = new Dictionary<string, nint>(StringComparer.OrdinalIgnoreCase);
        _dllBytes = imageBytes.ToArray();
        _mappingFlags = mappingFlags;
        _peImage = new PEImage(imageBytes);
        _process = Process.GetCurrentProcess();

        ValidateArchitecture();
    }

    /// <summary>
    /// Initialises an instance of the <see cref="LocalLibraryMapper"/> class with the functionality to map a DLL from disk into the current process
    /// </summary>
    public LocalLibraryMapper(string dllFilePath, MappingFlags mappingFlags = MappingFlags.None)
    {
        if (!File.Exists(dllFilePath))
        {
            throw new ArgumentException("The provided file path did not point to a valid file");
        }

        var imageBytes = File.ReadAllBytes(dllFilePath);

        _dependencyHandles = new Dictionary<string, nint>(StringComparer.OrdinalIgnoreCase);
        _dllBytes = imageBytes.ToArray();
        _mappingFlags = mappingFlags;
        _peImage = new PEImage(imageBytes);
        _process = Process.GetCurrentProcess();

        ValidateArchitecture();
    }

    /// <summary>
    /// Maps the DLL into the current process
    /// </summary>
    public void MapLibrary()
    {
        if (DllBaseAddress != 0)
        {
            return;
        }

        var cleanupStack = new Stack<Action>();

        try
        {
            AllocateImage();
            cleanupStack.Push(FreeImage);

            LoadDependencies();
            cleanupStack.Push(FreeDependencies);

            BuildImportAddressTable();
            RelocateImage();
            MapHeaders();
            MapSections();

            InsertExceptionHandlers();
            cleanupStack.Push(RemoveExceptionHandlers);

            CallInitialisationRoutines(DllReason.ProcessAttach);
            EraseHeaders();
        }
        catch
        {
            while (cleanupStack.TryPop(out var cleanupRoutine))
            {
                Executor.IgnoreExceptions(cleanupRoutine);
            }

            throw;
        }
    }

    /// <summary>
    /// Unmaps the DLL from the current process
    /// </summary>
    public void UnmapLibrary()
    {
        if (DllBaseAddress == 0)
        {
            return;
        }

        var topLevelException = default(Exception);

        try
        {
            CallInitialisationRoutines(DllReason.ProcessDetach);
        }

        catch (Exception exception)
        {
            topLevelException = exception;
        }

        Executor.IgnoreExceptions(RemoveExceptionHandlers);
        Executor.IgnoreExceptions(FreeDependencies);
        Executor.IgnoreExceptions(FreeImage);

        if (topLevelException is not null)
        {
            throw topLevelException;
        }
    }

    /// <summary>
    /// Gets the address of a function exported by the DLL, or zero if it exports no such function
    /// </summary>
    public nint GetFunctionAddress(string functionName)
    {
        ArgumentException.ThrowIfNullOrEmpty(functionName);

        return ResolveExportedFunction(_peImage.ExportDirectory.GetExportedFunction(functionName));
    }

    /// <summary>
    /// Gets the address of a function exported by the DLL under an ordinal, or zero if it exports no such function
    /// </summary>
    public nint GetFunctionAddress(int functionOrdinal)
    {
        return ResolveExportedFunction(_peImage.ExportDirectory.GetExportedFunction(functionOrdinal));
    }

    private void ValidateArchitecture()
    {
        var is64BitImage = _peImage.Headers.PEHeader!.Magic == PEMagic.PE32Plus;

        if (is64BitImage != Environment.Is64BitProcess)
        {
            throw new BadImageFormatException("The provided DLL did not match the architecture of the current process");
        }
    }

    private nint ResolveExportedFunction(ExportedFunction? exportedFunction)
    {
        if (DllBaseAddress == 0)
        {
            throw new InvalidOperationException("The DLL is not currently mapped");
        }

        if (exportedFunction is null)
        {
            return 0;
        }

        if (exportedFunction.ForwarderString is null)
        {
            return DllBaseAddress + exportedFunction.RelativeAddress;
        }

        // A forwarded export names the module and function it was forwarded to, e.g. "NTDLL.RtlExitUserThread"
        var forwarder = exportedFunction.ForwarderString.Split('.', 2);

        if (forwarder.Length != 2)
        {
            throw new BadImageFormatException($"The DLL forwarded an export to the malformed target {exportedFunction.ForwarderString}");
        }

        var moduleHandle = LoadDependency($"{forwarder[0]}.dll");

        // An ordinal forwarder writes the ordinal behind a hash, e.g. "NTDLL.#1"
        return forwarder[1].StartsWith('#')
            ? Kernel32.GetProcAddressByOrdinal(moduleHandle, int.Parse(forwarder[1][1..]))
            : Kernel32.GetProcAddress(moduleHandle, forwarder[1]);
    }

    private void AllocateImage()
    {
        var sizeOfImage = _peImage.Headers.PEHeader!.SizeOfImage;
        var preferredBaseAddress = unchecked((nint) _peImage.Headers.PEHeader!.ImageBase);

        // Try the preferred base address first. Landing there means no relocations are needed, which is
        // the only way an image whose relocations were stripped can be mapped at all
        DllBaseAddress = Kernel32.VirtualAllocEx(_process.SafeHandle, preferredBaseAddress, sizeOfImage, AllocationType.Commit | AllocationType.Reserve, ProtectionType.ReadWrite);

        if (DllBaseAddress == 0)
        {
            DllBaseAddress = Kernel32.VirtualAllocEx(_process.SafeHandle, 0, sizeOfImage, AllocationType.Commit | AllocationType.Reserve, ProtectionType.ReadWrite);
        }

        if (DllBaseAddress == 0)
        {
            throw new Win32Exception();
        }
    }

    private void FreeImage()
    {
        _process.FreeBuffer(DllBaseAddress);
        DllBaseAddress = 0;
    }

    private void LoadDependencies()
    {
        foreach (var importDescriptor in _peImage.ImportDirectory.GetImportDescriptors())
        {
            LoadDependency(importDescriptor.Name);
        }
    }

    private nint LoadDependency(string libraryName)
    {
        if (_dependencyHandles.TryGetValue(libraryName, out var existingHandle))
        {
            return existingHandle;
        }

        var moduleHandle = Kernel32.LoadLibrary(libraryName);

        if (moduleHandle == 0)
        {
            throw new DllNotFoundException($"Failed to load the dependency {libraryName}");
        }

        _dependencyHandles.Add(libraryName, moduleHandle);

        return moduleHandle;
    }

    private void FreeDependencies()
    {
        foreach (var moduleHandle in _dependencyHandles.Values)
        {
            Kernel32.FreeLibrary(moduleHandle);
        }

        _dependencyHandles.Clear();
    }

    private void BuildImportAddressTable()
    {
        foreach (var importDescriptor in _peImage.ImportDirectory.GetImportDescriptors())
        {
            var moduleHandle = LoadDependency(importDescriptor.Name);

            foreach (var (functionName, functionOrdinal, functionOffset) in importDescriptor.Functions)
            {
                var functionAddress = functionName is null
                    ? Kernel32.GetProcAddressByOrdinal(moduleHandle, functionOrdinal)
                    : Kernel32.GetProcAddress(moduleHandle, functionName);

                if (functionAddress == 0)
                {
                    throw new EntryPointNotFoundException($"Failed to resolve an import of {importDescriptor.Name}");
                }

                // Write the function address into the import address table
                MemoryMarshal.Write(_dllBytes.Span[functionOffset..], in functionAddress);
            }
        }
    }

    private void RelocateImage()
    {
        var preferredBaseAddress = unchecked((nint) _peImage.Headers.PEHeader!.ImageBase);

        if (DllBaseAddress == preferredBaseAddress)
        {
            return;
        }

        // Without a relocation table there is nothing to correct. That is fine for an image that holds no
        // absolute addresses, which is common for a small DLL built without the CRT, and broken for one
        // linked with /FIXED, which holds them and can no longer have them fixed
        if (_peImage.Headers.CoffHeader.Characteristics.HasFlag(Characteristics.RelocsStripped))
        {
            throw new BadImageFormatException("The DLL could not be mapped at its preferred base address and its relocations were stripped");
        }

        if (Environment.Is64BitProcess)
        {
            var delta = (ulong) DllBaseAddress - _peImage.Headers.PEHeader!.ImageBase;

            foreach (var relocation in _peImage.RelocationDirectory.GetRelocations())
            {
                if (relocation.Type != RelocationType.Dir64)
                {
                    continue;
                }

                var relocationValue = MemoryMarshal.Read<ulong>(_dllBytes.Span[relocation.Offset..]) + delta;
                MemoryMarshal.Write(_dllBytes.Span[relocation.Offset..], in relocationValue);
            }
        }

        else
        {
            var delta = (uint) DllBaseAddress - (uint) _peImage.Headers.PEHeader!.ImageBase;

            foreach (var relocation in _peImage.RelocationDirectory.GetRelocations())
            {
                if (relocation.Type != RelocationType.HighLow)
                {
                    continue;
                }

                var relocationValue = MemoryMarshal.Read<uint>(_dllBytes.Span[relocation.Offset..]) + delta;
                MemoryMarshal.Write(_dllBytes.Span[relocation.Offset..], in relocationValue);
            }
        }
    }

    private void MapHeaders()
    {
        var headerBytes = _dllBytes.Span[.._peImage.Headers.PEHeader!.SizeOfHeaders];
        _process.WriteSpan(DllBaseAddress, headerBytes);
    }

    private void MapSections()
    {
        var sectionHeaders = _peImage.Headers.SectionHeaders.AsEnumerable();

        if (_peImage.Headers.CorHeader is null || !_peImage.Headers.CorHeader.Flags.HasFlag(CorFlags.ILOnly))
        {
            sectionHeaders = sectionHeaders.Where(sectionHeader => !sectionHeader.SectionCharacteristics.HasFlag(SectionCharacteristics.MemDiscardable));
        }

        foreach (var sectionHeader in sectionHeaders)
        {
            var sectionAddress = DllBaseAddress + sectionHeader.VirtualAddress;

            // Map the raw section if not empty
            if (sectionHeader.SizeOfRawData > 0)
            {
                var sectionBytes = _dllBytes.Span.Slice(sectionHeader.PointerToRawData, sectionHeader.SizeOfRawData);
                _process.WriteSpan(sectionAddress, sectionBytes);
            }

            // Determine the protection to apply to the section
            ProtectionType sectionProtection;

            if (sectionHeader.SectionCharacteristics.HasFlag(SectionCharacteristics.MemExecute))
            {
                if (sectionHeader.SectionCharacteristics.HasFlag(SectionCharacteristics.MemWrite))
                {
                    sectionProtection = sectionHeader.SectionCharacteristics.HasFlag(SectionCharacteristics.MemRead) ? ProtectionType.ExecuteReadWrite : ProtectionType.ExecuteWriteCopy;
                }
                else
                {
                    sectionProtection = sectionHeader.SectionCharacteristics.HasFlag(SectionCharacteristics.MemRead) ? ProtectionType.ExecuteRead : ProtectionType.Execute;
                }
            }
            else if (sectionHeader.SectionCharacteristics.HasFlag(SectionCharacteristics.MemWrite))
            {
                sectionProtection = sectionHeader.SectionCharacteristics.HasFlag(SectionCharacteristics.MemRead) ? ProtectionType.ReadWrite : ProtectionType.WriteCopy;
            }
            else
            {
                sectionProtection = sectionHeader.SectionCharacteristics.HasFlag(SectionCharacteristics.MemRead) ? ProtectionType.ReadOnly : ProtectionType.NoAccess;
            }

            if (sectionHeader.SectionCharacteristics.HasFlag(SectionCharacteristics.MemNotCached))
            {
                sectionProtection |= ProtectionType.NoCache;
            }

            // Calculate the aligned section size
            var sectionAlignment = _peImage.Headers.PEHeader!.SectionAlignment;
            var alignedSectionSize = Math.Max(sectionHeader.SizeOfRawData, sectionHeader.VirtualSize);
            alignedSectionSize = alignedSectionSize + sectionAlignment - 1 - (alignedSectionSize + sectionAlignment - 1) % sectionAlignment;

            // Adjust the protection of the aligned section
            _process.ProtectBuffer(sectionAddress, alignedSectionSize, sectionProtection);
        }

        // The remote mapper gets this for free when it creates a thread in the target. Here the code was
        // just written into memory this process may already have cached, so it has to be flushed by hand
        if (!Kernel32.FlushInstructionCache(_process.SafeHandle, DllBaseAddress, _peImage.Headers.PEHeader!.SizeOfImage))
        {
            throw new Win32Exception();
        }
    }

    private void InsertExceptionHandlers()
    {
        // Only x64 unwinds from a table. On x86 the handler chain lives on the stack, so there is nothing
        // to register
        if (!Environment.Is64BitProcess)
        {
            return;
        }

        var exceptionTableDirectory = _peImage.Headers.PEHeader!.ExceptionTableDirectory;

        if (exceptionTableDirectory.Size == 0)
        {
            return;
        }

        var functionTableAddress = DllBaseAddress + exceptionTableDirectory.RelativeVirtualAddress;
        var entryCount = exceptionTableDirectory.Size / Unsafe.SizeOf<ImageRuntimeFunctionEntry>();

        if (!Ntdll.RtlAddFunctionTable(functionTableAddress, entryCount, DllBaseAddress))
        {
            throw new ApplicationException("Failed to register the exception handlers of the DLL");
        }

        _functionTableAddress = functionTableAddress;
    }

    private void RemoveExceptionHandlers()
    {
        if (_functionTableAddress == 0)
        {
            return;
        }

        Ntdll.RtlDeleteFunctionTable(_functionTableAddress);
        _functionTableAddress = 0;
    }

    private unsafe void CallInitialisationRoutines(DllReason reason)
    {
        if (_mappingFlags.HasFlag(MappingFlags.SkipInitRoutines))
        {
            return;
        }

        // Call the entry point of any TLS callbacks
        foreach (var callbackAddress in _peImage.TlsDirectory.GetTlsCallbacks().Select(callback => DllBaseAddress + callback.RelativeAddress))
        {
            ((delegate* unmanaged[Stdcall]<nint, uint, nint, int>) callbackAddress)(DllBaseAddress, (uint) reason, 0);
        }

        if ((_peImage.Headers.CorHeader?.Flags.HasFlag(CorFlags.ILOnly) ?? false) || _peImage.Headers.PEHeader!.AddressOfEntryPoint == 0)
        {
            return;
        }

        // Call the DLL entry point
        var entryPointAddress = DllBaseAddress + _peImage.Headers.PEHeader!.AddressOfEntryPoint;

        if (((delegate* unmanaged[Stdcall]<nint, uint, nint, int>) entryPointAddress)(DllBaseAddress, (uint) reason, 0) == 0)
        {
            throw new ApplicationException($"Failed to call the DLL entry point with {reason:G}");
        }
    }

    private void EraseHeaders()
    {
        if (!_mappingFlags.HasFlag(MappingFlags.DiscardHeaders))
        {
            return;
        }

        var headerBytes = new byte[_peImage.Headers.PEHeader!.SizeOfHeaders];
        _process.WriteSpan(DllBaseAddress, headerBytes.AsSpan());
    }
}
