using System.Runtime.InteropServices;
using Xunit;

namespace Lunar.Tests;

/// <summary>
/// Tests for mapping into the current process. Unlike <see cref="LibraryMapperTests"/> these need no
/// target process, but the image has to match the architecture of the test runner, so they are x64 only.
///
/// StaticTls.dll and Exception.dll are deliberately absent from every theory, because neither is
/// supported in process. See <see cref="MapLibrary_DoesNotSupportCppExceptions"/> for the second one.
/// </summary>
public class LocalLibraryMapperTests
{
    private const string _testBinaryDirectoryPath = @"..\..\..\..\..\bin\TestBinaries";

    private static string X64(string dllName)
    {
        return Path.Combine(_testBinaryDirectoryPath, "x64", "Release", dllName);
    }

    [Theory]
    [InlineData("Basic.dll")]
    [InlineData("Exports.dll")]
    [InlineData("TlsCallback.dll")]
    public void MapLibrary_MapsX64Library(string dllName)
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64(dllName));

        // Act
        libraryMapper.MapLibrary();

        try
        {
            // Assert
            Assert.NotEqual(0, libraryMapper.DllBaseAddress);
        }
        finally
        {
            libraryMapper.UnmapLibrary();
        }
    }

    [Theory]
    [InlineData("Basic.dll")]
    [InlineData("Exports.dll")]
    [InlineData("TlsCallback.dll")]
    public void UnmapLibrary_UnmapsX64Library(string dllName)
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64(dllName));

        // Act
        libraryMapper.MapLibrary();
        libraryMapper.UnmapLibrary();

        // Assert
        Assert.Equal(0, libraryMapper.DllBaseAddress);
    }

    /// <summary>
    /// A C++ throw inside a mapped image asks RtlPcToFileHeader for the module that holds its throw
    /// information, and an image that was never added to the loader module list is not found there. The
    /// catch in its own entry point therefore never runs and the exception escapes into the caller.
    ///
    /// The remote mapper gets around this by calling RtlInsertInvertedFunctionTable, an undocumented
    /// ntdll routine it locates through downloaded symbols. Map the DLL into a process with
    /// <see cref="LibraryMapper"/> if it needs to throw.
    /// </summary>
    [Fact]
    public void MapLibrary_DoesNotSupportCppExceptions()
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64("Exception.dll"));

        // Act & Assert
        Assert.ThrowsAny<Exception>(libraryMapper.MapLibrary);

        // Everything allocated on the way in is released again when a phase fails
        Assert.Equal(0, libraryMapper.DllBaseAddress);
    }

    [Fact]
    public unsafe void MapLibrary_CallsEntryPoint()
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64("Exports.dll"));
        libraryMapper.MapLibrary();

        try
        {
            // Act
            var isInitialised = (delegate* unmanaged[Cdecl]<int>) libraryMapper.GetFunctionAddress("IsInitialised");

            // Assert
            Assert.Equal(1, isInitialised());
        }
        finally
        {
            libraryMapper.UnmapLibrary();
        }
    }

    [Fact]
    public unsafe void MapLibrary_CallsExportedFunction()
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64("Exports.dll"));
        libraryMapper.MapLibrary();

        try
        {
            // Act
            var add = (delegate* unmanaged[Cdecl]<int, int, int>) libraryMapper.GetFunctionAddress("Add");

            // Assert
            Assert.Equal(5, add(2, 3));
            Assert.Equal(0, add(-7, 7));
        }
        finally
        {
            libraryMapper.UnmapLibrary();
        }
    }

    [Fact]
    public unsafe void MapLibrary_ResolvesImports()
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64("Exports.dll"));
        libraryMapper.MapLibrary();

        try
        {
            // Act
            var usesImport = (delegate* unmanaged[Cdecl]<int>) libraryMapper.GetFunctionAddress("UsesImport");

            // Assert
            Assert.Equal(1, usesImport());
        }
        finally
        {
            libraryMapper.UnmapLibrary();
        }
    }

    /// <summary>
    /// The second image cannot take the preferred base address, which the first one holds, so it is
    /// mapped elsewhere and has to be relocated. If the pointer to its static data were left alone,
    /// GetText would hand back an address belonging to the first image or to nothing at all.
    /// </summary>
    [Fact]
    public void MapLibrary_RelocatesImage()
    {
        // Arrange
        var firstMapper = new LocalLibraryMapper(X64("Exports.dll"));
        var secondMapper = new LocalLibraryMapper(X64("Exports.dll"));

        // Act
        firstMapper.MapLibrary();
        secondMapper.MapLibrary();

        try
        {
            // Assert
            Assert.NotEqual(firstMapper.DllBaseAddress, secondMapper.DllBaseAddress);
            Assert.Equal("moonlight", ReadText(firstMapper));
            Assert.Equal("moonlight", ReadText(secondMapper));
        }
        finally
        {
            secondMapper.UnmapLibrary();
            firstMapper.UnmapLibrary();
        }
    }

    [Fact]
    public void MapLibrary_ErasesHeadersWhenRequested()
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64("Exports.dll"), MappingFlags.DiscardHeaders);

        // Act
        libraryMapper.MapLibrary();

        try
        {
            // Assert
            Assert.Equal(0, Marshal.ReadByte(libraryMapper.DllBaseAddress));
            Assert.Equal(0, Marshal.ReadByte(libraryMapper.DllBaseAddress + 1));

            // The exports still resolve, because they are read from the file bytes and not from the image
            Assert.NotEqual(0, libraryMapper.GetFunctionAddress("Add"));
        }
        finally
        {
            libraryMapper.UnmapLibrary();
        }
    }

    [Fact]
    public void MapLibrary_DoesNotCallEntryPointWhenSkipped()
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64("Exports.dll"), MappingFlags.SkipInitRoutines);

        // Act
        libraryMapper.MapLibrary();

        try
        {
            // Assert
            Assert.Equal(0, CallIsInitialised(libraryMapper));
        }
        finally
        {
            libraryMapper.UnmapLibrary();
        }
    }

    [Fact]
    public void GetFunctionAddress_ReturnsZeroForUnknownFunction()
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64("Exports.dll"));
        libraryMapper.MapLibrary();

        try
        {
            // Act & Assert
            Assert.Equal(0, libraryMapper.GetFunctionAddress("NoSuchFunction"));
        }
        finally
        {
            libraryMapper.UnmapLibrary();
        }
    }

    [Fact]
    public void GetFunctionAddress_ResolvesByOrdinal()
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64("Exports.dll"));
        libraryMapper.MapLibrary();

        try
        {
            // Act & Assert
            Assert.Equal(libraryMapper.GetFunctionAddress("Add"), libraryMapper.GetFunctionAddress(1));
        }
        finally
        {
            libraryMapper.UnmapLibrary();
        }
    }

    [Fact]
    public void GetFunctionAddress_ThrowsWhenNotMapped()
    {
        // Arrange
        var libraryMapper = new LocalLibraryMapper(X64("Exports.dll"));

        // Act & Assert
        Assert.Throws<InvalidOperationException>(() => libraryMapper.GetFunctionAddress("Add"));
    }

    [Fact]
    public void Constructor_RejectsLibraryOfAnotherArchitecture()
    {
        // Arrange
        var dllFilePath = Path.Combine(_testBinaryDirectoryPath, "x86", "Release", "Exports.dll");

        // Act & Assert
        Assert.Throws<BadImageFormatException>(() => new LocalLibraryMapper(dllFilePath));
    }

    [Fact]
    public void Constructor_RejectsEmptyBytes()
    {
        // Act & Assert
        Assert.Throws<ArgumentException>(() => new LocalLibraryMapper(Memory<byte>.Empty));
    }

    private static unsafe string? ReadText(LocalLibraryMapper libraryMapper)
    {
        var getText = (delegate* unmanaged[Cdecl]<nint>) libraryMapper.GetFunctionAddress("GetText");

        // The memory belongs to the image, so it is copied out before anything is unmapped
        return Marshal.PtrToStringAnsi(getText());
    }

    private static unsafe int CallIsInitialised(LocalLibraryMapper libraryMapper)
    {
        var isInitialised = (delegate* unmanaged[Cdecl]<int>) libraryMapper.GetFunctionAddress("IsInitialised");
        return isInitialised();
    }
}
