## Moonlight (Lunar fork)

A native DLL mapping library that supports direct memory mapping

---

### Notable features

- Exception handler initialisation
- Static TLS initialisation
- SxS dependency resolution
- TLS callback execution
- WOW64 and x64 support
- Junk/polimorfic shellcode for signature evation
- In process mapping with exported function lookup (`LocalLibraryMapper`)

---

### Caveats

- The latest version of the PDB for ntdll.dll is downloaded and cached on disk by the library
- `LocalLibraryMapper` initialises neither static TLS nor C++ exception handling, so a DLL that needs
  either has to be mapped into a process with `LibraryMapper` instead

---

### Getting started

The example below demonstrates a basic implementation of the library

```c#
var process = Process.GetProcessesByName("")[0];
var dllFilePath = "";
var flags = MappingFlags.DiscardHeaders;
var mapper = new LibraryMapper(process, dllFilePath, flags);

mapper.MapLibrary();
```

---

### LibraryMapper Class

Provides the functionality to map a DLL from disk or memory into a process

```c#
public class LibraryMapper
```

### Constructors

Initialises an instance of the `LibraryMapper` class with the functionality to map a DLL from memory into a process

```c#
public LibraryMapper(Process, Memory<byte>, MappingFlags);
```

Initialises an instance of the `LibraryMapper` class with the functionality to map a DLL from disk into a process

```c#
public LibraryMapper(Process, string, MappingFlags);
```

### Properties

The base address of the DLL in the process

```c#
public nint DllBaseAddress { get; }
```

### Methods

Maps the DLL into the process

```c#
public void MapLibrary();
```

Unmaps the DLL from the process

```c#
public void UnmapLibrary();
```

---

### LocalLibraryMapper Class

Provides the functionality to map a DLL from disk or memory into the current process

```c#
public class LocalLibraryMapper
```

Mapping into the caller means the address of any function the DLL exports can be handed back and called
directly, which is the one thing `LibraryMapper` cannot offer. In exchange, two of its features are out
of reach: static TLS is not initialised, and a C++ throw inside the image cannot find its own module
through `RtlPcToFileHeader`, so its handlers never run. The unwind tables are still registered with
`RtlAddFunctionTable`, which is enough to walk the stack through mapped frames.

```c#
var dllFilePath = "";
var mapper = new LocalLibraryMapper(dllFilePath);

mapper.MapLibrary();

var address = mapper.GetFunctionAddress("SomeExport");
```

### Constructors

Initialises an instance of the `LocalLibraryMapper` class with the functionality to map a DLL from memory into the current process

```c#
public LocalLibraryMapper(Memory<byte>, MappingFlags);
```

Initialises an instance of the `LocalLibraryMapper` class with the functionality to map a DLL from disk into the current process

```c#
public LocalLibraryMapper(string, MappingFlags);
```

### Properties

The base address of the DLL in the current process

```c#
public nint DllBaseAddress { get; }
```

### Methods

Maps the DLL into the current process

```c#
public void MapLibrary();
```

Unmaps the DLL from the current process

```c#
public void UnmapLibrary();
```

Gets the address of a function exported by the DLL, or zero if it exports no such function

```c#
public nint GetFunctionAddress(string);
public nint GetFunctionAddress(int);
```

---

### MappingFlags Enum

Defines actions that the mapper should perform during the mapping process

```c#
[Flags]
public enum MappingFlags
```

### Fields

Default value

```c#
MappingsFlags.None
```

Specifies that the header region of the DLL should be discarded after mapping

```c#
MappingsFlags.DiscardHeaders 
```

Specifies that the entry point of any TLS callbacks and the DLL should not be called

```c#
MappingsFlags.SkipInitRoutines
```
