using System.IO;
using Guardian.Desktop.Infrastructure;

namespace Guardian.Desktop.Tests;

public sealed class ExclusionStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "guardian-tests-" + Guid.NewGuid().ToString("N"));

    private string File_ => Path.Combine(_dir, "exclusions.json");

    private string Folder(string name) => Path.Combine(_dir, name);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    [Fact]
    public void Add_ValidFolder_IsAddedAndPersisted()
    {
        var store = new ExclusionStore(File_);

        Assert.Equal(ExclusionAddResult.Added, store.Add(Folder("Downloads")));

        var reloaded = new ExclusionStore(File_);
        Assert.Single(reloaded.Entries);
        Assert.Equal(Path.GetFullPath(Folder("Downloads")), reloaded.Entries[0].Path);
    }

    [Fact]
    public void IsExcluded_CoversFolderAndChildren_ButNotSiblingWithSamePrefix()
    {
        var store = new ExclusionStore(File_);
        store.Add(Folder("Downloads"));

        Assert.True(store.IsExcluded(Folder("Downloads")));
        Assert.True(store.IsExcluded(Path.Combine(Folder("Downloads"), "sub", "a.exe")));
        Assert.False(store.IsExcluded(Path.Combine(Folder("Downloads-old"), "a.exe")));
        Assert.False(store.IsExcluded(Path.Combine(_dir, "other", "a.exe")));
    }

    [Fact]
    public void IsExcluded_IsCaseInsensitive()
    {
        var store = new ExclusionStore(File_);
        store.Add(Folder("Downloads"));

        Assert.True(store.IsExcluded(Path.Combine(Folder("DOWNLOADS"), "a.exe")));
    }

    [Fact]
    public void Add_SameFolderTwice_IsDuplicate_EvenWithTrailingSeparator()
    {
        var store = new ExclusionStore(File_);
        store.Add(Folder("Downloads"));

        Assert.Equal(ExclusionAddResult.Duplicate, store.Add(Folder("Downloads") + Path.DirectorySeparatorChar));
        Assert.Single(store.Entries);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("dossier-relatif")]
    public void Add_InvalidPath_IsRejected(string? path)
    {
        var store = new ExclusionStore(File_);

        Assert.Equal(ExclusionAddResult.Invalid, store.Add(path));
        Assert.Empty(store.Entries);
    }

    [Fact]
    public void Add_DriveRoot_IsTooBroad()
    {
        var store = new ExclusionStore(File_);
        var root = Path.GetPathRoot(Path.GetTempPath())!;

        Assert.Equal(ExclusionAddResult.TooBroad, store.Add(root));
    }

    [Fact]
    public void Add_WindowsFolder_IsTooBroad()
    {
        var store = new ExclusionStore(File_);
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        Assert.Equal(ExclusionAddResult.TooBroad, store.Add(windows));
        Assert.Equal(ExclusionAddResult.TooBroad, store.Add(Path.Combine(windows, "System32")));
    }

    [Fact]
    public void Remove_DeletesTheEntry_AndRaisesChanged()
    {
        var store = new ExclusionStore(File_);
        store.Add(Folder("Downloads"));
        var raised = 0;
        store.Changed += () => raised++;

        Assert.True(store.Remove(Folder("Downloads")));

        Assert.Empty(store.Entries);
        Assert.False(store.IsExcluded(Path.Combine(Folder("Downloads"), "a.exe")));
        Assert.Equal(1, raised);
        Assert.False(store.Remove(Folder("Downloads")));
    }

    [Fact]
    public void Load_WithCorruptedFile_StartsEmpty()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(File_, "{ pas du json");

        var store = new ExclusionStore(File_);

        Assert.Empty(store.Entries);
    }
}
