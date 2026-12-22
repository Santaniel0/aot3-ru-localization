using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace Aot3RuInstaller
{
    public sealed class FontPatchResult
    {
        public int GlyphsCropped;
        public long RdbEntryOffset;
        public string ExternalFilePath;
        public bool RootRdbBackupCreated;
    }

    /// <summary>
    /// Patches Koei Tecmo Katana Engine Western SDF font package R_G1N[ENG] (FileKTID 0x741774E9,
    /// TypeInfoKTID 0x786DCD84) to fix full-width CJK spacing on Russian Cyrillic glyphs in Face 0
    /// (subtitles, tutorials, banners) and Face 2 (bold display/HUD), while leaving Face 1 (serif,
    /// already native proportional) untouched.
    ///
    /// Uses Katana Engine's native uncompressed external-file mechanism (root.rdb Flags = 0x00010000
    /// -> asset\fdata\release\data\e9\0x741774e9.file with 0x38-byte IDRK0000 header) so the 76 MB
    /// 0xa700bdbf.fdata container is never modified.
    /// </summary>
    public static class Aot3FontPatcher
    {
        public const uint WesternG1nFileKtid = 0x741774E9U;
        public const uint G1nTypeInfoKtid = 0x786DCD84U;
        public const uint FlagExternalUncompressed = 0x00010000U;
        private const string FallbackFdataName = "0xa700bdbf.fdata";

        private static readonly string CyrillicUpper = "ЁАБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ";
        private static readonly string CyrillicLower = "абвгдежзийклмнопрстуфхцчшщъыьэюяё";

        private static string GetReleaseDir(string gameDir)
        {
            return Path.Combine(gameDir, "asset", "fdata", "release");
        }

        public static string GetExternalFontPath(string gameDir)
        {
            return Path.Combine(GetReleaseDir(gameDir), "data", "e9", "0x741774e9.file");
        }

        public static string GetRootRdbPath(string gameDir)
        {
            return Path.Combine(GetReleaseDir(gameDir), "root.rdb");
        }

        public static string GetRootRdxPath(string gameDir)
        {
            return Path.Combine(GetReleaseDir(gameDir), "root.rdx");
        }

        private sealed class RdbEntryInfo
        {
            public long Offset;
            public ulong EntrySize;
            public ulong ExtraSize;
            public ulong FileSize;
            public uint Flags;
            public uint FdataOffset;
            public ushort RdxIndex;
            public bool HasFdataLocation;
        }

        private static RdbEntryInfo FindRdbEntry(byte[] rdb, uint targetFileKtid, uint targetTypeInfoKtid)
        {
            if (rdb.Length < 0x20 || Encoding.ASCII.GetString(rdb, 0, 8) != "_DRK0000")
                throw new InvalidDataException("Файл root.rdb имеет неверную сигнатуру (ожидался _DRK0000).");

            uint hdrSize = BitConverter.ToUInt32(rdb, 8);
            uint count = BitConverter.ToUInt32(rdb, 16);
            long pos = hdrSize;

            for (uint i = 0; i < count && pos + 0x38 <= rdb.Length; i++)
            {
                if (rdb[pos] != (byte)'I' || rdb[pos + 1] != (byte)'D' ||
                    rdb[pos + 2] != (byte)'R' || rdb[pos + 3] != (byte)'K')
                    throw new InvalidDataException("Нарушена структура записей root.rdb на смещении 0x" + pos.ToString("X"));

                ulong entrySize = BitConverter.ToUInt64(rdb, (int)pos + 0x08);
                ulong extraSize = BitConverter.ToUInt64(rdb, (int)pos + 0x10);
                ulong fileSize = BitConverter.ToUInt64(rdb, (int)pos + 0x18);
                uint fileKtid = BitConverter.ToUInt32(rdb, (int)pos + 0x24);
                uint typeKtid = BitConverter.ToUInt32(rdb, (int)pos + 0x28);
                uint flags = BitConverter.ToUInt32(rdb, (int)pos + 0x2C);

                if (fileKtid == targetFileKtid && typeKtid == targetTypeInfoKtid)
                {
                    var info = new RdbEntryInfo
                    {
                        Offset = pos,
                        EntrySize = entrySize,
                        ExtraSize = extraSize,
                        FileSize = fileSize,
                        Flags = flags
                    };

                    // Parse trailing 13-byte extra record: [0x01, mode, offset:u32, compEntrySize:u32, rdxIndex:u16, 0x00]
                    if (extraSize >= 12 && pos + 0x38 + (long)extraSize <= rdb.Length)
                    {
                        int ex = (int)pos + 0x38;
                        if (rdb[ex] == 0x01 && (rdb[ex + 1] == 0x04 || rdb[ex + 1] == 0x14))
                        {
                            info.FdataOffset = BitConverter.ToUInt32(rdb, ex + 2);
                            info.RdxIndex = BitConverter.ToUInt16(rdb, ex + 10);
                            info.HasFdataLocation = true;
                        }
                    }
                    return info;
                }

                long step = ((long)entrySize + 3L) & ~3L;
                if (step < 0x38) throw new InvalidDataException("Некорректный размер записи root.rdb.");
                pos += step;
            }

            return null;
        }

        private static string ResolveFdataPath(string gameDir, ushort rdxIndex)
        {
            string releaseDir = GetReleaseDir(gameDir);
            string rdxPath = GetRootRdxPath(gameDir);
            if (File.Exists(rdxPath))
            {
                byte[] rdx = File.ReadAllBytes(rdxPath);
                for (int off = 0; off + 8 <= rdx.Length; off += 8)
                {
                    ushort idx = BitConverter.ToUInt16(rdx, off);
                    ushort marker = BitConverter.ToUInt16(rdx, off + 2);
                    uint ktid = BitConverter.ToUInt32(rdx, off + 4);
                    if (idx == rdxIndex)
                    {
                        string fname = string.Format("0x{0:x8}.fdata", ktid);
                        if (marker == 0xFFFF)
                            return Path.Combine(releaseDir, fname);
                        int mp = marker & 0xFF;
                        if (mp >= 1 && mp <= 8)
                            return Path.Combine(Path.Combine(releaseDir, "MountPoint_" + mp), fname);
                    }
                }
            }
            return Path.Combine(releaseDir, FallbackFdataName);
        }

        private static byte[] ReadAndDecompressIdrk(string fdataPath, long offset, out uint origUnk30)
        {
            using (var fs = File.OpenRead(fdataPath))
            using (var br = new BinaryReader(fs))
            {
                fs.Position = offset;
                string magic = Encoding.ASCII.GetString(br.ReadBytes(8));
                if (magic != "IDRK0000")
                    throw new InvalidDataException("Неверная сигнатура IDRK0000 в " + Path.GetFileName(fdataPath));

                br.ReadUInt64(); // sectionBytes
                ulong dataBytes = br.ReadUInt64();
                ulong uncompSize = br.ReadUInt64();
                uint paramBytes = br.ReadUInt32();
                uint fileKtid = br.ReadUInt32();
                uint typeKtid = br.ReadUInt32();
                uint flags = br.ReadUInt32();
                origUnk30 = br.ReadUInt32();
                uint paramCount = br.ReadUInt32();

                if (fileKtid != WesternG1nFileKtid || typeKtid != G1nTypeInfoKtid)
                    throw new InvalidDataException("Несовпадение KTID шрифта внутри " + Path.GetFileName(fdataPath));

                if (paramBytes > 0 || paramCount > 0)
                    fs.Position += paramBytes + paramCount * 12;

                byte[] payload = br.ReadBytes((int)dataBytes);
                bool isChunkedZlib = (((flags >> 20) & 0x3FU) == 4U);
                if (!isChunkedZlib)
                {
                    if ((ulong)payload.Length != uncompSize)
                        throw new InvalidDataException("Неожиданный размер несжатого G1N.");
                    return payload;
                }

                using (var outMs = new MemoryStream((int)uncompSize))
                {
                    int pos = 0;
                    while (pos + 10 <= payload.Length && (ulong)outMs.Length < uncompSize)
                    {
                        int cLen = BitConverter.ToUInt16(payload, pos);
                        if (cLen <= 0 || pos + 10 + cLen > payload.Length) break;

                        if (cLen >= 2 && payload[pos + 10] == 0x78)
                        {
                            using (var cms = new MemoryStream(payload, pos + 12, cLen - 2))
                            using (var ds = new DeflateStream(cms, CompressionMode.Decompress))
                                ds.CopyTo(outMs);
                        }
                        else
                        {
                            outMs.Write(payload, pos + 10, cLen);
                        }
                        pos += 10 + cLen;
                    }

                    byte[] result = outMs.ToArray();
                    if ((ulong)result.Length != uncompSize)
                        throw new InvalidDataException(string.Format(
                            "Ошибка распаковки шрифта G1N: ожидалось {0} байт, получено {1}.", uncompSize, result.Length));
                    return result;
                }
            }
        }

        private static bool CropGlyphHorizontal(byte[] g1n, uint dataBase, uint faceOffset, char ch, int targetL, int targetR, bool onlyShrink)
        {
            ushort gid = BitConverter.ToUInt16(g1n, (int)faceOffset + (int)ch * 2);
            if (gid == 0) return false;

            int mOff = (int)faceOffset + 0x20000 + gid * 12;
            int oldW = g1n[mOff + 0];
            int h = g1n[mOff + 1]; // 64
            if (oldW <= 0 || oldW > 64 || h != 64) return false;

            uint offFmt = BitConverter.ToUInt32(g1n, mOff + 8);
            if ((offFmt & 0xF0000000U) != 0x20000000U) return false; // 8-bit SDF only
            int dOff = (int)dataBase + (int)(offFmt & 0x0FFFFFFFU);
            if (dOff + 4096 > g1n.Length) return false;

            int inkMinX = 999, inkMaxX = -1;
            for (int y = 0; y < h; y++)
            {
                int row = dOff + y * oldW;
                for (int x = 0; x < oldW; x++)
                {
                    if (g1n[row + x] >= 128)
                    {
                        if (x < inkMinX) inkMinX = x;
                        if (x > inkMaxX) inkMaxX = x;
                    }
                }
            }
            if (inkMaxX < 0) return false;

            int oldL = inkMinX;
            int oldR = oldW - 1 - inkMaxX;
            int effL = onlyShrink ? Math.Min(oldL, targetL) : targetL;
            int effR = onlyShrink ? Math.Min(oldR, targetR) : targetR;

            int inkW = inkMaxX - inkMinX + 1;
            int newW = inkW + effL + effR;
            if (newW > 64)
            {
                int excess = newW - 64;
                int cutL = excess / 2;
                int cutR = excess - cutL;
                effL = Math.Max(0, effL - cutL);
                effR = Math.Max(0, effR - cutR);
                newW = inkW + effL + effR;
            }
            if (newW == oldW && effL == oldL) return false;

            int shiftX = inkMinX - effL;
            byte[] dst = new byte[4096]; // zero-initialized (cleanly zeroes tail bytes newW*64..4095)
            for (int y = 0; y < h; y++)
            {
                int srcRow = dOff + y * oldW;
                int dstRow = y * newW;
                for (int x = 0; x < newW; x++)
                {
                    int sx = x + shiftX;
                    if (sx >= 0 && sx < oldW)
                        dst[dstRow + x] = g1n[srcRow + sx];
                }
            }

            Buffer.BlockCopy(dst, 0, g1n, dOff, 4096);
            g1n[mOff + 0] = (byte)newW;
            g1n[mOff + 4] = (byte)newW;
            return true;
        }

        private static int PatchWesternG1nMetrics(byte[] g1n)
        {
            if (g1n.Length < 0x2C || Encoding.ASCII.GetString(g1n, 0, 8) != "_N1G0000")
                throw new InvalidDataException("Неверная сигнатура шрифта (ожидался _N1G0000).");

            uint dataBase = BitConverter.ToUInt32(g1n, 0x14);
            uint faceCount = BitConverter.ToUInt32(g1n, 0x1C);
            if (faceCount < 3)
                throw new InvalidDataException("Неожиданное число начертаний в G1N: " + faceCount);

            uint face0Off = BitConverter.ToUInt32(g1n, 0x20);
            uint face2Off = BitConverter.ToUInt32(g1n, 0x28);

            int cropped = 0;

            // Face 0 (Sans-serif — subtitles, tutorials, red system banners):
            // Target sidebearings L=8, R=7 match native Latin SDF padding (avg 7.7 / 7.1) with zero halo clipping.
            foreach (char ch in CyrillicUpper)
                if (CropGlyphHorizontal(g1n, dataBase, face0Off, ch, 8, 7, true)) cropped++;
            foreach (char ch in CyrillicLower)
                if (CropGlyphHorizontal(g1n, dataBase, face0Off, ch, 8, 7, true)) cropped++;
            if (CropGlyphHorizontal(g1n, dataBase, face0Off, '\u03A9', 8, 7, true)) cropped++; // Ω
            if (CropGlyphHorizontal(g1n, dataBase, face0Off, '\u2014', 7, 7, true)) cropped++; // — (fix L=16, R=8 asymmetry)

            // Face 1 (Serif — pause menu, lore titles): ALREADY natively proportional — leave untouched!

            // Face 2 (Bold sans-serif display / HUD):
            // Target sidebearings UPPER L=8, R=7; lower + Ω L=7, R=7; em-dash already tight (W=55, L=5, R=5) — leave untouched!
            foreach (char ch in CyrillicUpper)
                if (CropGlyphHorizontal(g1n, dataBase, face2Off, ch, 8, 7, true)) cropped++;
            foreach (char ch in CyrillicLower)
                if (CropGlyphHorizontal(g1n, dataBase, face2Off, ch, 7, 7, true)) cropped++;
            if (CropGlyphHorizontal(g1n, dataBase, face2Off, '\u03A9', 7, 7, true)) cropped++; // Ω

            return cropped;
        }

        private static void WriteExternalIdrkAtomic(string outFilePath, string tempDir, byte[] g1nData, uint unk30)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(outFilePath));
            Directory.CreateDirectory(tempDir);
            string tmpPath = Path.Combine(tempDir, "0x741774e9.file.ru_tmp");

            try
            {
                using (var fs = File.Create(tmpPath))
                using (var bw = new BinaryWriter(fs))
                {
                    ulong dataBytes = (ulong)g1nData.Length;
                    ulong sectionBytes = 0x38UL + dataBytes;

                    bw.Write(Encoding.ASCII.GetBytes("IDRK0000")); // +0x00
                    bw.Write(sectionBytes);                        // +0x08
                    bw.Write(dataBytes);                           // +0x10
                    bw.Write(dataBytes);                           // +0x18 (uncompSize)
                    bw.Write(0U);                                  // +0x20 (paramDataBytes)
                    bw.Write(WesternG1nFileKtid);                  // +0x24
                    bw.Write(G1nTypeInfoKtid);                     // +0x28
                    bw.Write(0U);                                  // +0x2C (flags = 0 -> uncompressed!)
                    bw.Write(unk30);                               // +0x30
                    bw.Write(0U);                                  // +0x34 (paramCount = 0)
                    bw.Write(g1nData);                             // +0x38..
                }

                ClearReadOnly(outFilePath);
                try
                {
                    if (File.Exists(outFilePath))
                        File.Replace(tmpPath, outFilePath, null, true);
                    else
                        File.Move(tmpPath, outFilePath);
                }
                catch
                {
                    if (File.Exists(outFilePath)) File.Delete(outFilePath);
                    File.Move(tmpPath, outFilePath);
                }
            }
            catch
            {
                if (File.Exists(tmpPath))
                {
                    try { File.Delete(tmpPath); } catch { }
                }
                throw;
            }
        }

        private static void WriteBytesAtomic(string targetPath, string tempDir, byte[] data)
        {
            Directory.CreateDirectory(tempDir);
            string tmpPath = Path.Combine(tempDir, Path.GetFileName(targetPath) + ".ru_tmp");
            try
            {
                File.WriteAllBytes(tmpPath, data);
                ClearReadOnly(targetPath);
                try
                {
                    if (File.Exists(targetPath))
                        File.Replace(tmpPath, targetPath, null, true);
                    else
                        File.Move(tmpPath, targetPath);
                }
                catch
                {
                    if (File.Exists(targetPath)) File.Delete(targetPath);
                    File.Move(tmpPath, targetPath);
                }
            }
            catch
            {
                if (File.Exists(tmpPath))
                {
                    try { File.Delete(tmpPath); } catch { }
                }
                throw;
            }
        }

        private static void ClearReadOnly(string path)
        {
            if (!File.Exists(path)) return;
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReadOnly) != 0)
                File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
        }

        /// <summary>Everything needed to apply the font fix, computed without writing to the game folder.</summary>
        public sealed class FontPlan
        {
            public int GlyphsCropped;
            internal byte[] G1n;
            internal uint Unk30;
            internal byte[] OriginalRdb;  // null if root.rdb is already patched and has no backup
            internal byte[] PatchedRdb;
            internal long EntryOffset;
        }

        private static byte[] WithExternalFont(byte[] rdb, long entryOffset, ulong fileSize)
        {
            // Only fileSize and the 4-byte Flags field (0x00420000 -> 0x00010000) change
            byte[] patched = (byte[])rdb.Clone();
            Buffer.BlockCopy(BitConverter.GetBytes(fileSize), 0, patched, (int)entryOffset + 0x18, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(FlagExternalUncompressed), 0, patched, (int)entryOffset + 0x2C, 4);
            return patched;
        }

        private static bool BytesEqual(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }

        /// <summary>
        /// Returns the original root.rdb. After a game update the file on disk is a new original and the
        /// backup is stale: restoring it would point the engine at wrong offsets for every resource.
        /// Returns null if the file is patched and there is no backup.
        /// </summary>
        private static byte[] ResolveOriginalRdb(byte[] current, string rdbBakPath)
        {
            var entry = FindRdbEntry(current, WesternG1nFileKtid, G1nTypeInfoKtid);
            if (entry == null || entry.Flags != FlagExternalUncompressed) return current;
            if (!File.Exists(rdbBakPath)) return null;

            byte[] backup = File.ReadAllBytes(rdbBakPath);
            if (backup.Length == current.Length &&
                BytesEqual(WithExternalFont(backup, entry.Offset, entry.FileSize), current))
                return backup;
            throw new InvalidDataException(
                "root.rdb изменён, а его резервная копия — от другой версии игры. " +
                "Выполните «Проверить целостность файлов игры» в Steam и запустите установщик снова.");
        }

        public static FontPlan PrepareFontFix(string gameDir, string bakDir, Action<string> log)
        {
            Action<string> info = m => { if (log != null) log(m); };
            byte[] current = File.ReadAllBytes(GetRootRdbPath(gameDir));
            byte[] original = ResolveOriginalRdb(current, Path.Combine(bakDir, "root.rdb.bak"));
            if (original == null)
                info("Внимание: root.rdb уже содержит флаг внешнего шрифта без бэкапа — обновляю файл шрифта.");
            byte[] rdb = original ?? current;

            var entry = FindRdbEntry(rdb, WesternG1nFileKtid, G1nTypeInfoKtid);
            if (entry == null)
                throw new InvalidDataException("Запись западного шрифта R_G1N[ENG] (0x741774E9) не найдена в root.rdb.");
            if (!entry.HasFdataLocation)
                throw new InvalidDataException("В записи 0x741774E9 файла root.rdb отсутствуют координаты .fdata.");

            string fdataPath = ResolveFdataPath(gameDir, entry.RdxIndex);
            if (!File.Exists(fdataPath))
                throw new FileNotFoundException("Контейнер шрифтов не найден: " + fdataPath, fdataPath);

            info("Распаковка западного SDF-шрифта R_G1N[ENG] из " + Path.GetFileName(fdataPath) + "...");
            var plan = new FontPlan { OriginalRdb = original, EntryOffset = entry.Offset };
            plan.G1n = ReadAndDecompressIdrk(fdataPath, entry.FdataOffset, out plan.Unk30);

            info("Коррекция межбуквенных интервалов кириллицы (Face 0 и Face 2)...");
            plan.GlyphsCropped = PatchWesternG1nMetrics(plan.G1n);
            if (plan.GlyphsCropped < 130)
                throw new InvalidOperationException("Ожидалось исправление >= 130 глифов кириллицы, исправлено: " + plan.GlyphsCropped);

            plan.PatchedRdb = WithExternalFont(rdb, entry.Offset, (ulong)plan.G1n.Length);
            return plan;
        }

        public static FontPatchResult InstallFontFix(string gameDir, string bakDir, Action<string> log)
        {
            Action<string> info = m => { if (log != null) log(m); };
            string rdbPath = GetRootRdbPath(gameDir);
            string extFilePath = GetExternalFontPath(gameDir);
            var plan = PrepareFontFix(gameDir, bakDir, log);

            if (plan.OriginalRdb != null)
            {
                info("Создание резервной копии root.rdb.bak...");
                WriteBytesAtomic(Path.Combine(bakDir, "root.rdb.bak"), bakDir, plan.OriginalRdb);
            }

            info("Запись исправленного шрифта: asset\\fdata\\release\\data\\e9\\0x741774e9.file...");
            WriteExternalIdrkAtomic(extFilePath, bakDir, plan.G1n, plan.Unk30);

            info("Обновление флага шрифта в root.rdb...");
            WriteBytesAtomic(rdbPath, bakDir, plan.PatchedRdb);

            // Post-write read-back verification directly from disk
            VerifyFontFixOnDisk(gameDir);
            info(string.Format("Шрифт исправлен и проверен на диске: откалибровано {0} SDF-глифов.", plan.GlyphsCropped));

            return new FontPatchResult
            {
                GlyphsCropped = plan.GlyphsCropped,
                RdbEntryOffset = plan.EntryOffset,
                ExternalFilePath = extFilePath,
                RootRdbBackupCreated = plan.OriginalRdb != null
            };
        }

        public static void VerifyFontFixOnDisk(string gameDir)
        {
            string rdbPath = GetRootRdbPath(gameDir);
            string extFilePath = GetExternalFontPath(gameDir);
            if (!File.Exists(extFilePath))
                throw new IOException("Проверка шрифта не прошла: файл data\\e9\\0x741774e9.file не найден на диске.");

            byte[] rdb = File.ReadAllBytes(rdbPath);
            var entry = FindRdbEntry(rdb, WesternG1nFileKtid, G1nTypeInfoKtid);
            if (entry == null || entry.Flags != FlagExternalUncompressed)
                throw new IOException("Проверка шрифта не прошла: в root.rdb не сохранился флаг 0x00010000.");

            byte[] ext = File.ReadAllBytes(extFilePath);
            if (ext.Length < 0x38 + 0x2C || Encoding.ASCII.GetString(ext, 0, 8) != "IDRK0000")
                throw new IOException("Проверка шрифта не прошла: повреждён заголовок IDRK0000.");

            ulong secBytes = BitConverter.ToUInt64(ext, 0x08);
            ulong datBytes = BitConverter.ToUInt64(ext, 0x10);
            uint flags = BitConverter.ToUInt32(ext, 0x2C);
            if (flags != 0 || secBytes != 0x38UL + datBytes || secBytes != (ulong)ext.Length)
                throw new IOException("Проверка шрифта не прошла: расхождение размеров в IDRK0000.");

            if (Encoding.ASCII.GetString(ext, 0x38, 8) != "_N1G0000")
                throw new IOException("Проверка шрифта не прошла: отсутствует сигнатура _N1G0000.");

            uint face0Off = BitConverter.ToUInt32(ext, 0x38 + 0x20);
            uint face2Off = BitConverter.ToUInt32(ext, 0x38 + 0x28);
            ushort gidC0 = BitConverter.ToUInt16(ext, 0x38 + (int)face0Off + ('С' * 2));
            ushort gidC2 = BitConverter.ToUInt16(ext, 0x38 + (int)face2Off + ('С' * 2));
            byte wC0 = ext[0x38 + (int)face0Off + 0x20000 + gidC0 * 12];
            byte wC2 = ext[0x38 + (int)face2Off + 0x20000 + gidC2 * 12];
            if (wC0 >= 45 || wC2 >= 48)
                throw new IOException(string.Format("Проверка шрифта не прошла: ширина 'С' осталась неверной (F0={0}, F2={1}).", wC0, wC2));
        }

        /// <summary>Throws if root.rdb is patched and its backup belongs to another game version.</summary>
        public static void EnsureCanUninstall(string gameDir, string bakDir)
        {
            string bak = Path.Combine(bakDir, "root.rdb.bak");
            if (File.Exists(bak) && File.Exists(GetRootRdbPath(gameDir)))
                ResolveOriginalRdb(File.ReadAllBytes(GetRootRdbPath(gameDir)), bak);
        }

        public static void UninstallFontFix(string gameDir, string bakDir, Action<string> log)
        {
            Action<string> info = m => { if (log != null) log(m); };
            string rdbPath = GetRootRdbPath(gameDir);
            string rdbBakPath = Path.Combine(bakDir, "root.rdb.bak");
            string extFilePath = GetExternalFontPath(gameDir);

            if (File.Exists(rdbBakPath))
            {
                if (File.Exists(rdbPath))
                {
                    byte[] current = File.ReadAllBytes(rdbPath);
                    byte[] original = ResolveOriginalRdb(current, rdbBakPath);
                    if (!BytesEqual(original, current))
                    {
                        info("Восстановление оригинального root.rdb...");
                        WriteBytesAtomic(rdbPath, bakDir, original);
                    }
                }
                else
                {
                    info("Файл root.rdb отсутствует — восстанавливаю из резервной копии...");
                    WriteBytesAtomic(rdbPath, bakDir, File.ReadAllBytes(rdbBakPath));
                }
                ClearReadOnly(rdbBakPath);
                File.Delete(rdbBakPath);
            }

            if (File.Exists(extFilePath))
            {
                info("Удаление внешнего файла шрифта data\\e9\\0x741774e9.file...");
                ClearReadOnly(extFilePath);
                File.Delete(extFilePath);
            }
        }
    }
}
