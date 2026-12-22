# Binary Verification Suite

10-test end-to-end verification suite for AOT3 Russian localization archives (Aot3LocTests.cs). Needs real game files; compile it together with `src/Aot3Patcher.cs`, `src/Aot3KeyFinder.cs` and `src/Aot3FontPatcher.cs`.

`SyntheticPatchTests.cs` needs no game files: it builds a fake game folder and checks install, game update, reinstall and uninstall. Run it with `tests/run_synthetic.sh` (Mono).
