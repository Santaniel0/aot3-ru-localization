using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;

namespace Aot3LocTests
{
    public class ArcHeaderInfo
    {
        public uint Magic;
        public uint Version;
        public ulong HeaderSize;
        public uint EntrySize;
        public uint Count;
        public ulong TableOffset;
        public long FileLength;
    }

    public class ArcEntry
    {
        public ulong Hash;
        public uint Flag;
        public uint Pad;
        public ulong Size;
        public ulong Offset;
        public byte[] RawData;
    }

    public class ArcArchive
    {
        public ArcHeaderInfo Header;
        public List<ArcEntry> Entries;
        public Dictionary<ulong, ArcEntry> Map;
    }

    public class TextEntry
    {
        public uint Id;
        public byte[] Meta; // 12 bytes at +8..+19
        public string Text;
    }

    public class TextBin
    {
        public byte[] HeaderExtra; // 8 bytes at +8..+15
        public List<TextEntry> Entries = new List<TextEntry>();

        public static TextBin Parse(byte[] data)
        {
            if (data == null || data.Length < 16)
                throw new Exception("TextBin too short");
            int count = BitConverter.ToInt32(data, 0);
            int poolSize = BitConverter.ToInt32(data, 4);
            if (count < 0 || poolSize < 0)
                throw new Exception(string.Format("TextBin negative header fields: count={0}, poolSize={1}", count, poolSize));
            long expectedLen = 16L + (long)count * 20L + (long)poolSize;
            if (expectedLen != data.Length)
                throw new Exception(string.Format("TextBin size mismatch: expected {0}, got {1}", expectedLen, data.Length));

            var tb = new TextBin();
            tb.HeaderExtra = new byte[8];
            Buffer.BlockCopy(data, 8, tb.HeaderExtra, 0, 8);

            int tableEnd = 16 + count * 20;
            for (int i = 0; i < count; i++)
            {
                int eo = 16 + i * 20;
                uint id = BitConverter.ToUInt32(data, eo);
                int rel = BitConverter.ToInt32(data, eo + 4);
                byte[] meta = new byte[12];
                Buffer.BlockCopy(data, eo + 8, meta, 0, 12);

                int strOff = eo + 4 + rel;
                if (strOff < tableEnd || strOff >= data.Length)
                    throw new Exception(string.Format("String offset OOB at entry {0}: {1} (tableEnd={2}, len={3})", i, strOff, tableEnd, data.Length));
                int end = strOff;
                while (end < data.Length && data[end] != 0) end++;
                if (end >= data.Length)
                    throw new Exception(string.Format("Unterminated string at entry {0}", i));
                string s = Encoding.UTF8.GetString(data, strOff, end - strOff);

                tb.Entries.Add(new TextEntry { Id = id, Meta = meta, Text = s });
            }
            return tb;
        }
    }

    public class Crypto
    {
        public byte[] Key;
        public byte[] Iv;
        public byte[] Tail;

        // {key, iv, tail} offsets per AOT3.exe build, newest first
        static readonly int[][] KnownOffsets = {
            new[] { 0x3F2B564, 0x362EA60, 0x362E710 },
            new[] { 0x3F2B3F4, 0x362E660, 0x362E310 }
        };

        public static Crypto Open(string exePath, byte[] sample)
        {
            byte[] exe = File.ReadAllBytes(exePath);
            foreach (var o in KnownOffsets)
            {
                var c = new Crypto(exe, o[0], o[1], o[2]);
                try { TextBin.Parse(c.Decrypt(sample)); return c; }
                catch (Exception) { }
            }
            throw new Exception("Unknown AOT3.exe build: add its offsets to KnownOffsets");
        }

        Crypto(byte[] exe, int keyOff, int ivOff, int tailOff)
        {
            Key = new byte[32];
            for (int w = 0; w < 8; w++)
            {
                int o = keyOff + w * 4;
                Key[w * 4 + 0] = exe[o + 3];
                Key[w * 4 + 1] = exe[o + 2];
                Key[w * 4 + 2] = exe[o + 1];
                Key[w * 4 + 3] = exe[o + 0];
            }
            Iv = new byte[16];
            Buffer.BlockCopy(exe, ivOff, Iv, 0, 16);
            Tail = new byte[304];
            Buffer.BlockCopy(exe, tailOff, Tail, 0, 304);
        }

        public byte[] Decrypt(byte[] data)
        {
            byte[] outBuf = (byte[])data.Clone();
            int fullLen = (data.Length / 16) * 16;
            byte[] lastCt = (byte[])Iv.Clone();
            if (fullLen > 0)
            {
                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.None;
                    aes.Key = Key;
                    aes.IV = Iv;
                    using (var dec = aes.CreateDecryptor())
                        dec.TransformBlock(data, 0, fullLen, outBuf, 0);
                }
                Buffer.BlockCopy(data, fullLen - 16, lastCt, 0, 16);
            }
            int rem = data.Length - fullLen;
            if (rem > 0)
            {
                int prev = lastCt[0];
                for (int j = 0; j < rem; j++)
                {
                    byte ct = data[fullLen + j];
                    int idx = prev % 19;
                    outBuf[fullLen + j] = (byte)(ct ^ Tail[idx * 16 + j] ^ lastCt[j]);
                    prev = ct;
                }
            }
            return outBuf;
        }

        public byte[] Encrypt(byte[] plain)
        {
            byte[] outBuf = (byte[])plain.Clone();
            int fullLen = (plain.Length / 16) * 16;
            byte[] lastCt = (byte[])Iv.Clone();
            if (fullLen > 0)
            {
                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.None;
                    aes.Key = Key;
                    aes.IV = Iv;
                    using (var enc = aes.CreateEncryptor())
                        enc.TransformBlock(plain, 0, fullLen, outBuf, 0);
                }
                Buffer.BlockCopy(outBuf, fullLen - 16, lastCt, 0, 16);
            }
            int rem = plain.Length - fullLen;
            if (rem > 0)
            {
                int prev = lastCt[0];
                for (int j = 0; j < rem; j++)
                {
                    int idx = prev % 19;
                    byte ct = (byte)(plain[fullLen + j] ^ Tail[idx * 16 + j] ^ lastCt[j]);
                    outBuf[fullLen + j] = ct;
                    prev = ct;
                }
            }
            return outBuf;
        }

        public static ulong HashPath(string s)
        {
            ulong h = 0xCBF29CE484222325UL;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '.' || c == '/') c = '_';
                else if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                h ^= (ulong)(sbyte)(byte)c;
                h *= 0x100000001B3UL;
            }
            return h;
        }
    }

    public class TableDef
    {
        public string Category;
        public string DirStr;
        public string FnStr;
    }

    public class FraBinPair
    {
        public string Name;
        public TextBin InstFra;
        public TextBin BakFra;
        public TextBin InstEng;
    }

    public class TestSuite
    {
        static readonly string[] StFiles = {
            "text_data/Type/Common/StringType_GUI.bin",
            "text_data/Type/Common/StringType_PM.bin",
            "text_data/Type/Common/StringType_JK.bin",
            "text_data/Type/Common/StringType_NM.bin",
            "text_data/Type/Common/StringType_SI.bin",
            "text_data/Type/Common/StringType_MEV.bin",
            "text_data/Type/Common/StringType_CEV.bin",
            "text_data/Type/Common/StringType_DM.bin",
            "text_data/Type/Common/StringType_RT.bin",
            "text_data/Type/Common/StringType_GEV.bin",
            "text_data/Type/Common/StringType_SV.bin",
            "text_data/Type/Common/StringType_VMES.bin"
        };

        static readonly string[] AllLangs = { "JPN", "ENG", "FRA", "ITA", "GER", "ESE", "SCH", "TCH", "HAN" };

        static readonly Regex RxMustache = new Regex(@"\{\{[^}]+\}\}", RegexOptions.Compiled);
        static readonly Regex RxColorOpen = new Regex(@"<color\s+[^>]+>", RegexOptions.Compiled);
        static readonly Regex RxColorClose = new Regex(@"</color>", RegexOptions.Compiled);
        static readonly Regex RxPronoun = new Regex(@"<pronoun>(.*?)</pronoun>", RegexOptions.Compiled | RegexOptions.Singleline);
        static readonly Regex RxEuGrammar = new Regex(@"<eu_grammar\s+([^>]+)>(.*?)</eu_grammar>", RegexOptions.Compiled | RegexOptions.Singleline);
        static readonly Regex RxPrintf = new Regex(@"%[0-9\.\-\+]*[sdfxXu]", RegexOptions.Compiled);

        Crypto _crypto;
        ArcArchive _instData1;
        ArcArchive _instData4;
        ArcArchive _bakData1;
        ArcArchive _bakData4;
        List<TableDef> _tables;
        List<FraBinPair> _allFraPairs;

        static bool BytesEqual(byte[] a, byte[] b)
        {
            if (a == null || b == null) return a == b;
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
            {
                if (a[i] != b[i]) return false;
            }
            return true;
        }

        static string ReadCStr(byte[] b, int off)
        {
            if (off < 0 || off >= b.Length) return "";
            int e = off;
            while (e < b.Length && b[e] != 0) e++;
            return Encoding.UTF8.GetString(b, off, e - off);
        }

        static ArcArchive ReadArc(string path)
        {
            var arc = new ArcArchive();
            arc.Entries = new List<ArcEntry>();
            arc.Map = new Dictionary<ulong, ArcEntry>();
            using (var fs = File.OpenRead(path))
            using (var br = new BinaryReader(fs))
            {
                var h = new ArcHeaderInfo();
                h.FileLength = fs.Length;
                if (fs.Length < 0x20)
                    throw new Exception("Archive too short: " + path);
                h.Magic = br.ReadUInt32();
                h.Version = br.ReadUInt32();
                h.HeaderSize = br.ReadUInt64();
                h.EntrySize = br.ReadUInt32();
                h.Count = br.ReadUInt32();
                h.TableOffset = br.ReadUInt64();
                arc.Header = h;

                if (h.Magic != 0x9186A482U)
                    throw new Exception(string.Format("Bad .arc magic in {0}: 0x{1:X8}", path, h.Magic));

                fs.Position = (long)h.TableOffset;
                for (uint i = 0; i < h.Count; i++)
                {
                    var e = new ArcEntry();
                    e.Hash = br.ReadUInt64();
                    e.Flag = br.ReadUInt32();
                    e.Pad = br.ReadUInt32();
                    e.Size = br.ReadUInt64();
                    e.Offset = br.ReadUInt64();
                    arc.Entries.Add(e);
                }
                foreach (var e in arc.Entries)
                {
                    if ((long)e.Offset >= 0 && (long)e.Offset <= fs.Length && (long)e.Size >= 0 && (long)(e.Offset + e.Size) <= fs.Length)
                    {
                        fs.Position = (long)e.Offset;
                        e.RawData = br.ReadBytes((int)e.Size);
                    }
                    arc.Map[e.Hash] = e;
                }
            }
            return arc;
        }

        static List<TableDef> DiscoverTables(Dictionary<ulong, ArcEntry> map, Crypto crypto)
        {
            var result = new List<TableDef>();
            var seen = new HashSet<string>();
            foreach (var sf in StFiles)
            {
                string cat = Path.GetFileNameWithoutExtension(sf).Replace("StringType_", "");
                ArcEntry ae;
                if (!map.TryGetValue(Crypto.HashPath("./asset/bulk/" + sf), out ae)) continue;
                byte[] d = crypto.Decrypt(ae.RawData);
                int n = BitConverter.ToInt32(d, 0);
                for (int i = 0; i < n; i++)
                {
                    int eo = 16 + i * 24;
                    if (eo + 24 > d.Length) break;
                    string dirStr = ReadCStr(d, eo + 8 + BitConverter.ToInt32(d, eo + 8));
                    string fnStr = ReadCStr(d, eo + 12 + BitConverter.ToInt32(d, eo + 12));
                    string key = dirStr + "|" + fnStr;
                    if (seen.Contains(key)) continue;
                    if (map.ContainsKey(Crypto.HashPath("./asset/bulk/" + dirStr + "ENG/" + fnStr)) &&
                        map.ContainsKey(Crypto.HashPath("./asset/bulk/" + dirStr + "FRA/" + fnStr)))
                    {
                        seen.Add(key);
                        result.Add(new TableDef { Category = cat, DirStr = dirStr, FnStr = fnStr });
                    }
                }
            }
            return result;
        }

        static Dictionary<string, int> CountMatches(Regex rx, string s)
        {
            var d = new Dictionary<string, int>();
            foreach (Match m in rx.Matches(s))
            {
                string v = m.Value;
                int c;
                d.TryGetValue(v, out c);
                d[v] = c + 1;
            }
            return d;
        }

        static bool DictEquals(Dictionary<string, int> a, Dictionary<string, int> b, out string diff)
        {
            diff = "";
            foreach (var kv in a)
            {
                int bv;
                b.TryGetValue(kv.Key, out bv);
                if (bv != kv.Value)
                {
                    diff = string.Format("expected '{0}' x{1}, got x{2}", kv.Key, kv.Value, bv);
                    return false;
                }
            }
            foreach (var kv in b)
            {
                if (!a.ContainsKey(kv.Key))
                {
                    diff = string.Format("unexpected '{0}' x{1}", kv.Key, kv.Value);
                    return false;
                }
            }
            return true;
        }

        void LoadContext(string gameDir, string projDir)
        {
            string exePath = Path.Combine(gameDir, "AOT3.exe");
            string instData1Path = Path.Combine(gameDir, @"asset\archive\data1.arc");
            string instData4Path = Path.Combine(gameDir, @"asset\archive\data4.arc");
            string bakData1Path = Path.Combine(projDir, @"backup\data1.arc");
            string bakData4Path = Path.Combine(projDir, @"backup\data4.arc");

            string[] required = { exePath, instData1Path, instData4Path, bakData1Path, bakData4Path };
            foreach (var p in required)
            {
                if (!File.Exists(p))
                    throw new FileNotFoundException("Required file not found: " + p);
            }

            _instData1 = ReadArc(instData1Path);
            _instData4 = ReadArc(instData4Path);
            _bakData1 = ReadArc(bakData1Path);
            _bakData4 = ReadArc(bakData4Path);
            _crypto = Crypto.Open(exePath, _bakData1.Map[Crypto.HashPath("./asset/bulk/text_data/ENG/TitleMenuText.bin")].RawData);
            _tables = DiscoverTables(_bakData1.Map, _crypto);
        }

        void EnsureFraPairsLoaded()
        {
            if (_allFraPairs != null) return;
            _allFraPairs = new List<FraBinPair>(_tables.Count + 8);
            foreach (var t in _tables)
            {
                ulong fraH = Crypto.HashPath("./asset/bulk/" + t.DirStr + "FRA/" + t.FnStr);
                ulong engH = Crypto.HashPath("./asset/bulk/" + t.DirStr + "ENG/" + t.FnStr);
                var instFra = TextBin.Parse(_crypto.Decrypt(_instData1.Map[fraH].RawData));
                var bakFra = TextBin.Parse(_crypto.Decrypt(_bakData1.Map[fraH].RawData));
                var instEng = TextBin.Parse(_crypto.Decrypt(_instData1.Map[engH].RawData));
                _allFraPairs.Add(new FraBinPair
                {
                    Name = "data1:" + t.Category + "/" + t.FnStr,
                    InstFra = instFra,
                    BakFra = bakFra,
                    InstEng = instEng
                });
            }
            for (int i = 0; i < 8; i++)
            {
                var instFra = TextBin.Parse(_crypto.Decrypt(_instData4.Entries[16 + i].RawData));
                var bakFra = TextBin.Parse(_crypto.Decrypt(_bakData4.Entries[16 + i].RawData));
                var instEng = TextBin.Parse(_crypto.Decrypt(_instData4.Entries[i].RawData));
                _allFraPairs.Add(new FraBinPair
                {
                    Name = "data4:PC_" + i,
                    InstFra = instFra,
                    BakFra = bakFra,
                    InstEng = instEng
                });
            }
        }

        // TEST 1: AES-256-CBC + 19x16 tail XOR Encrypt->Decrypt round-trip for lengths 0..512
        void Test_CryptoRoundTripAllRemainders(out string detail)
        {
            var rng = new Random(0x0A073137);
            bool[] seenRem = new bool[16];
            int transformedCount = 0;

            for (int len = 0; len <= 512; len++)
            {
                seenRem[len % 16] = true;
                byte[] plain = new byte[len];
                rng.NextBytes(plain);

                byte[] enc = _crypto.Encrypt(plain);
                if (enc.Length != plain.Length)
                    throw new Exception(string.Format("Encrypted length mismatch at len={0}: got {1}", len, enc.Length));

                if (len >= 16 && BytesEqual(enc, plain))
                    throw new Exception(string.Format("Encryption did not transform buffer at len={0}", len));
                if (len > 0 && !BytesEqual(enc, plain))
                    transformedCount++;

                byte[] dec = _crypto.Decrypt(enc);
                if (!BytesEqual(dec, plain))
                    throw new Exception(string.Format("Encrypt->Decrypt mismatch at len={0} (rem={1})", len, len % 16));

                // Also test Decrypt->Encrypt round-trip
                byte[] decRaw = _crypto.Decrypt(plain);
                byte[] reEnc = _crypto.Encrypt(decRaw);
                if (!BytesEqual(reEnc, plain))
                    throw new Exception(string.Format("Decrypt->Encrypt mismatch at len={0} (rem={1})", len, len % 16));
            }

            for (int r = 0; r < 16; r++)
            {
                if (!seenRem[r])
                    throw new Exception("Remainder not covered: " + r);
            }
            detail = string.Format("513 lengths (0..512, all 16 mod-16 remainders), {0}/512 non-empty transformed, 0 mismatches", transformedCount);
        }

        // TEST 2: FNV-1a path hash normalization & real entries in backup\data1.arc
        void Test_FnvHashAndKnownEntries(out string detail)
        {
            // Verify '.', '/', and uppercase normalization produce identical hashes
            var normPairs = new Tuple<string, string>[]
            {
                Tuple.Create(
                    "./asset/bulk/text_data/Type/Common/StringType_GUI.bin",
                    "__asset_bulk_text_data_type_common_stringtype_gui_bin"),
                Tuple.Create(
                    "./ASSET/BULK/TEXT_DATA/ENG/TITLEMENUTEXT.BIN",
                    "./asset/bulk/text_data/ENG/TitleMenuText.bin"),
                Tuple.Create(
                    "./asset/bulk/text_data/FRA/KeyGuideText.bin",
                    "__ASSET_BULK_TEXT_DATA_FRA_KEYGUIDETEXT_BIN")
            };
            foreach (var p in normPairs)
            {
                ulong h1 = Crypto.HashPath(p.Item1);
                ulong h2 = Crypto.HashPath(p.Item2);
                if (h1 != h2)
                    throw new Exception(string.Format("Normalization hash mismatch: '{0}' (0x{1:X16}) vs '{2}' (0x{3:X16})", p.Item1, h1, p.Item2, h2));
            }

            // Verify known entries exist in backup\data1.arc and decrypt cleanly
            string[] knownPaths = {
                "./asset/bulk/text_data/Type/Common/StringType_GUI.bin",
                "./asset/bulk/text_data/ENG/TitleMenuText.bin",
                "./asset/bulk/text_data/FRA/KeyGuideText.bin"
            };
            foreach (var kp in knownPaths)
            {
                ulong h = Crypto.HashPath(kp);
                ArcEntry ae;
                if (!_bakData1.Map.TryGetValue(h, out ae))
                    throw new Exception(string.Format("Known entry missing from backup data1.arc: {0} (hash 0x{1:X16})", kp, h));
                byte[] dec = _crypto.Decrypt(ae.RawData);
                if (kp.EndsWith("TitleMenuText.bin") || kp.EndsWith("KeyGuideText.bin"))
                {
                    var tb = TextBin.Parse(dec);
                    if (tb.Entries.Count == 0)
                        throw new Exception("Parsed empty TextBin for " + kp);
                }
            }

            int stFound = 0;
            foreach (var sf in StFiles)
            {
                if (_bakData1.Map.ContainsKey(Crypto.HashPath("./asset/bulk/" + sf)))
                    stFound++;
            }
            if (stFound != StFiles.Length)
                throw new Exception(string.Format("Expected all {0} StringType files in backup data1.arc, found {1}", StFiles.Length, stFound));

            detail = string.Format("normalization verified (3 pairs), all 3 key paths + {0}/{0} StringType tables found in backup data1.arc", stFound);
        }

        void CheckSingleArcContainer(string label, ArcArchive inst, ArcArchive bak, uint expectedCount)
        {
            if (inst.Header.Magic != 0x9186A482U)
                throw new Exception(string.Format("{0}: bad magic 0x{1:X8}", label, inst.Header.Magic));
            if (inst.Header.Version != 1U)
                throw new Exception(string.Format("{0}: expected version 1, got {1}", label, inst.Header.Version));
            if (inst.Header.HeaderSize != 0x20UL)
                throw new Exception(string.Format("{0}: expected headerSize 0x20, got 0x{1:X}", label, inst.Header.HeaderSize));
            if (inst.Header.EntrySize != 0x20U)
                throw new Exception(string.Format("{0}: expected entrySize 0x20, got 0x{1:X}", label, inst.Header.EntrySize));
            if (inst.Header.Count != expectedCount)
                throw new Exception(string.Format("{0}: expected {1} entries, got {2}", label, expectedCount, inst.Header.Count));
            if (bak.Header.Count != expectedCount)
                throw new Exception(string.Format("{0} backup: expected {1} entries, got {2}", label, expectedCount, bak.Header.Count));

            ulong tableEnd = inst.Header.TableOffset + (ulong)inst.Header.Count * (ulong)inst.Header.EntrySize;
            if (tableEnd > (ulong)inst.Header.FileLength)
                throw new Exception(string.Format("{0}: entry table overflows EOF", label));

            var ranges = new List<Tuple<ulong, ulong, int>>(inst.Entries.Count);
            for (int i = 0; i < inst.Entries.Count; i++)
            {
                var e = inst.Entries[i];
                if ((e.Offset & 0x1FUL) != 0)
                    throw new Exception(string.Format("{0}: entry {1} offset 0x{2:X} is not 32-byte aligned", label, i, e.Offset));
                if (e.Offset < tableEnd)
                    throw new Exception(string.Format("{0}: entry {1} offset 0x{2:X} overlaps header/table (tableEnd=0x{3:X})", label, i, e.Offset, tableEnd));
                if (e.Offset > (ulong)inst.Header.FileLength || e.Size > (ulong)inst.Header.FileLength - e.Offset)
                    throw new Exception(string.Format("{0}: entry {1} overflows EOF (off=0x{2:X}, sz=0x{3:X}, fileLen=0x{4:X})", label, i, e.Offset, e.Size, inst.Header.FileLength));
                ranges.Add(Tuple.Create(e.Offset, e.Offset + e.Size, i));
            }

            ranges.Sort((a, b) =>
            {
                int c = a.Item1.CompareTo(b.Item1);
                if (c != 0) return c;
                return a.Item2.CompareTo(b.Item2);
            });

            for (int i = 1; i < ranges.Count; i++)
            {
                if (ranges[i].Item1 < ranges[i - 1].Item2)
                    throw new Exception(string.Format("{0}: overlapping entries {1} [0x{2:X}..0x{3:X}) and {4} [0x{5:X}..0x{6:X})",
                        label, ranges[i - 1].Item3, ranges[i - 1].Item1, ranges[i - 1].Item2,
                        ranges[i].Item3, ranges[i].Item1, ranges[i].Item2));
            }

            // Exact same hash set & count as backup
            var instHashes = new HashSet<ulong>();
            var bakHashes = new HashSet<ulong>();
            foreach (var e in inst.Entries) instHashes.Add(e.Hash);
            foreach (var e in bak.Entries) bakHashes.Add(e.Hash);
            if (instHashes.Count != bakHashes.Count || !instHashes.SetEquals(bakHashes))
                throw new Exception(string.Format("{0}: hash set mismatch vs backup (inst={1}, bak={2})", label, instHashes.Count, bakHashes.Count));

            // Also verify entry order and Flag/Pad match backup
            for (int i = 0; i < inst.Entries.Count; i++)
            {
                if (inst.Entries[i].Hash != bak.Entries[i].Hash)
                    throw new Exception(string.Format("{0}: hash order mismatch at index {1}", label, i));
                if (inst.Entries[i].Flag != bak.Entries[i].Flag || inst.Entries[i].Pad != bak.Entries[i].Pad)
                    throw new Exception(string.Format("{0}: Flag/Pad mismatch at index {1}", label, i));
            }
        }

        // TEST 3: Arc container integrity for both installed data1.arc and data4.arc
        void Test_ArcContainerIntegrity(out string detail)
        {
            CheckSingleArcContainer("data1.arc", _instData1, _bakData1, 6561U);
            CheckSingleArcContainer("data4.arc", _instData4, _bakData4, 72U);
            detail = string.Format("data1.arc ({0} entries, {1} bytes) & data4.arc ({2} entries, {3} bytes): magic/ver/align/ranges/EOF/hashes all match backup",
                _instData1.Header.Count, _instData1.Header.FileLength,
                _instData4.Header.Count, _instData4.Header.FileLength);
        }

        void VerifyOnlySlot51LangLabelChanged(string label, ArcEntry instEntry, ArcEntry bakEntry)
        {
            var instTb = TextBin.Parse(_crypto.Decrypt(instEntry.RawData));
            var bakTb = TextBin.Parse(_crypto.Decrypt(bakEntry.RawData));
            if (!BytesEqual(instTb.HeaderExtra, bakTb.HeaderExtra))
                throw new Exception(label + ": HeaderExtra changed");
            if (instTb.Entries.Count != bakTb.Entries.Count)
                throw new Exception(label + ": entry count changed");
            if (instTb.Entries.Count <= 51)
                throw new Exception(label + ": missing slot 51");
            for (int k = 0; k < instTb.Entries.Count; k++)
            {
                if (instTb.Entries[k].Id != bakTb.Entries[k].Id)
                    throw new Exception(string.Format("{0}: slot [{1}] Id changed", label, k));
                if (!BytesEqual(instTb.Entries[k].Meta, bakTb.Entries[k].Meta))
                    throw new Exception(string.Format("{0}: slot [{1}] Meta changed", label, k));
                if (k == 51)
                {
                    if (bakTb.Entries[k].Text != "Français" || instTb.Entries[k].Text != "Русский")
                        throw new Exception(string.Format("{0}: slot [51] expected 'Français'->'Русский', got '{1}'->'{2}'",
                            label, bakTb.Entries[k].Text, instTb.Entries[k].Text));
                }
                else
                {
                    if (instTb.Entries[k].Text != bakTb.Entries[k].Text)
                        throw new Exception(string.Format("{0}: non-51 slot [{1}] changed: '{2}' -> '{3}'",
                            label, k, bakTb.Entries[k].Text, instTb.Entries[k].Text));
                }
            }
        }

        // TEST 4: Non-FRA entries byte-identical to backup except 8 non-FRA TitleMenuText slot [51]
        void Test_NonFraLanguagesUntouchedExceptLangLabel(out string detail)
        {
            var fraHashes1 = new HashSet<ulong>();
            foreach (var t in _tables)
                fraHashes1.Add(Crypto.HashPath("./asset/bulk/" + t.DirStr + "FRA/" + t.FnStr));

            var nonFraTitleHashes1 = new Dictionary<ulong, string>();
            foreach (var lg in AllLangs)
            {
                if (lg == "FRA") continue;
                nonFraTitleHashes1[Crypto.HashPath("./asset/bulk/text_data/" + lg + "/TitleMenuText.bin")] = lg;
            }
            if (nonFraTitleHashes1.Count != 8)
                throw new Exception("Expected 8 non-FRA TitleMenuText hashes in data1.arc");

            int d1Identical = 0, d1LangLabelChanged = 0;
            for (int i = 0; i < _instData1.Entries.Count; i++)
            {
                var ie = _instData1.Entries[i];
                var be = _bakData1.Entries[i];
                if (fraHashes1.Contains(ie.Hash)) continue;

                string lg;
                if (nonFraTitleHashes1.TryGetValue(ie.Hash, out lg))
                {
                    VerifyOnlySlot51LangLabelChanged("data1:" + lg + "/TitleMenuText.bin", ie, be);
                    d1LangLabelChanged++;
                }
                else
                {
                    if (!BytesEqual(ie.RawData, be.RawData))
                        throw new Exception(string.Format("data1.arc non-FRA entry index {0} (hash 0x{1:X16}) was modified!", i, ie.Hash));
                    d1Identical++;
                }
            }
            if (d1LangLabelChanged != 8)
                throw new Exception("Expected 8 non-FRA TitleMenuText entries in data1.arc, checked " + d1LangLabelChanged);

            int d4Identical = 0, d4LangLabelChanged = 0;
            for (int i = 0; i < _instData4.Entries.Count; i++)
            {
                if (i >= 16 && i <= 23) continue; // FRA entries
                var ie = _instData4.Entries[i];
                var be = _bakData4.Entries[i];
                if (i % 8 == 4)
                {
                    VerifyOnlySlot51LangLabelChanged("data4:entry[" + i + "]", ie, be);
                    d4LangLabelChanged++;
                }
                else
                {
                    if (!BytesEqual(ie.RawData, be.RawData))
                        throw new Exception(string.Format("data4.arc non-FRA entry index {0} (hash 0x{1:X16}) was modified!", i, ie.Hash));
                    d4Identical++;
                }
            }
            if (d4LangLabelChanged != 8)
                throw new Exception("Expected 8 non-FRA TitleMenuText entries in data4.arc, checked " + d4LangLabelChanged);

            detail = string.Format("data1: {0} byte-identical + {1} slot[51]-only; data4: {2} byte-identical + {3} slot[51]-only",
                d1Identical, d1LangLabelChanged, d4Identical, d4LangLabelChanged);
        }

        // TEST 5: "Français" appears 0 times and "Русский" appears in slot [51] of ALL 9 languages in BOTH data1 & data4
        void Test_LanguageSelectorAllNineLanguages(out string detail)
        {
            int francaisCount = 0;
            int russianSlot51Count = 0;

            foreach (var lg in AllLangs)
            {
                ulong h = Crypto.HashPath("./asset/bulk/text_data/" + lg + "/TitleMenuText.bin");
                ArcEntry ae;
                if (!_instData1.Map.TryGetValue(h, out ae))
                    throw new Exception("Missing data1 TitleMenuText for " + lg);
                var tb = TextBin.Parse(_crypto.Decrypt(ae.RawData));
                if (tb.Entries.Count <= 51 || tb.Entries[51].Text != "Русский")
                    throw new Exception(string.Format("data1 {0}/TitleMenuText.bin[51] expected 'Русский', got '{1}'",
                        lg, tb.Entries.Count > 51 ? tb.Entries[51].Text : "<OOB>"));
                russianSlot51Count++;
                for (int k = 0; k < tb.Entries.Count; k++)
                {
                    if (tb.Entries[k].Text.IndexOf("Français", StringComparison.OrdinalIgnoreCase) >= 0)
                        francaisCount++;
                }
            }

            for (int langIdx = 0; langIdx < 9; langIdx++)
            {
                var ae = _instData4.Entries[langIdx * 8 + 4];
                var tb = TextBin.Parse(_crypto.Decrypt(ae.RawData));
                if (tb.Entries.Count <= 51 || tb.Entries[51].Text != "Русский")
                    throw new Exception(string.Format("data4 langIdx={0} TitleMenuText[51] expected 'Русский', got '{1}'",
                        langIdx, tb.Entries.Count > 51 ? tb.Entries[51].Text : "<OOB>"));
                russianSlot51Count++;
                for (int k = 0; k < tb.Entries.Count; k++)
                {
                    if (tb.Entries[k].Text.IndexOf("Français", StringComparison.OrdinalIgnoreCase) >= 0)
                        francaisCount++;
                }
            }

            // Also verify 0 occurrences of "Français" across all 732 FRA files
            EnsureFraPairsLoaded();
            foreach (var pair in _allFraPairs)
            {
                for (int k = 0; k < pair.InstFra.Entries.Count; k++)
                {
                    if (pair.InstFra.Entries[k].Text.IndexOf("Français", StringComparison.OrdinalIgnoreCase) >= 0)
                        francaisCount++;
                }
            }

            if (francaisCount != 0)
                throw new Exception(string.Format("Found {0} occurrence(s) of 'Français' in installed archives", francaisCount));

            detail = string.Format("'Русский' verified in slot [51] across {0}/18 TitleMenuText files (9x data1 + 9x data4); 'Français' count = 0", russianSlot51Count);
        }

        // TEST 6: All 732 FRA TextBins parse cleanly and have identical slot count, Ids, and 12-byte Meta vs backup
        void Test_All732FraTextBinsBinaryAndMetadataParity(out string detail)
        {
            EnsureFraPairsLoaded();
            if (_tables.Count != 724)
                throw new Exception("Expected 724 FRA tables in data1.arc, found " + _tables.Count);
            if (_allFraPairs.Count != 732)
                throw new Exception("Expected 732 total FRA TextBins, found " + _allFraPairs.Count);

            long totalSlots = 0;
            foreach (var pair in _allFraPairs)
            {
                if (!BytesEqual(pair.InstFra.HeaderExtra, pair.BakFra.HeaderExtra))
                    throw new Exception(pair.Name + ": HeaderExtra mismatch vs backup");
                if (pair.InstFra.Entries.Count != pair.BakFra.Entries.Count)
                    throw new Exception(string.Format("{0}: slot count mismatch (inst={1}, bak={2})",
                        pair.Name, pair.InstFra.Entries.Count, pair.BakFra.Entries.Count));

                for (int i = 0; i < pair.InstFra.Entries.Count; i++)
                {
                    var ie = pair.InstFra.Entries[i];
                    var be = pair.BakFra.Entries[i];
                    if (ie.Id != be.Id)
                        throw new Exception(string.Format("{0}[{1}]: Id mismatch (inst={2}, bak={3})", pair.Name, i, ie.Id, be.Id));
                    if (!BytesEqual(ie.Meta, be.Meta))
                        throw new Exception(string.Format("{0}[{1}]: 12-byte Meta mismatch vs backup", pair.Name, i));
                    totalSlots++;
                }
            }

            detail = string.Format("732/732 FRA TextBins (724 data1 + 8 data4) parsed cleanly; {0} slots verified for exact HeaderExtra, Id, and 12-byte Meta parity", totalSlots);
        }

        // TEST 7: Placeholder & markup parity directly inside installed binary archives
        void Test_PlaceholderAndMarkupParityBinary(out string detail)
        {
            EnsureFraPairsLoaded();
            int nonEmptyChecked = 0;
            int errors = 0;
            var sampleErrors = new List<string>();

            Action<string> addErr = (msg) =>
            {
                errors++;
                if (sampleErrors.Count < 10) sampleErrors.Add(msg);
            };

            foreach (var pair in _allFraPairs)
            {
                int fraCount = pair.InstFra.Entries.Count;
                int engCount = pair.InstEng.Entries.Count;

                for (int i = 0; i < fraCount; i++)
                {
                    string fraVal = pair.InstFra.Entries[i].Text;
                    if (string.IsNullOrEmpty(fraVal)) continue;
                    nonEmptyChecked++;

                    if (i >= engCount)
                    {
                        addErr(string.Format("{0}[{1}]: FRA non-empty but slot OOB in ENG ({2})", pair.Name, i, engCount));
                        continue;
                    }
                    string engVal = pair.InstEng.Entries[i].Text;

                    // 1. {{...}} multiset
                    string diff;
                    if (!DictEquals(CountMatches(RxMustache, engVal), CountMatches(RxMustache, fraVal), out diff))
                        addErr(string.Format("{0}[{1}]: {{{{...}}}} mismatch: {2}", pair.Name, i, diff));

                    // 2. <color ...> and </color>
                    if (!DictEquals(CountMatches(RxColorOpen, engVal), CountMatches(RxColorOpen, fraVal), out diff))
                        addErr(string.Format("{0}[{1}]: <color> open mismatch: {2}", pair.Name, i, diff));
                    int engClose = RxColorClose.Matches(engVal).Count;
                    int fraClose = RxColorClose.Matches(fraVal).Count;
                    if (engClose != fraClose)
                        addErr(string.Format("{0}[{1}]: </color> count mismatch (eng={2}, fra={3})", pair.Name, i, engClose, fraClose));

                    // 3. <pronoun>A|B</pronoun>: Russian may ADD <pronoun> tags where ENG had none (just like native FRA has 936!)
                    var sp = RxPronoun.Matches(engVal);
                    var dp = RxPronoun.Matches(fraVal);
                    int openP = Regex.Matches(fraVal, @"<pronoun>").Count;
                    int closeP = Regex.Matches(fraVal, @"</pronoun>").Count;
                    if (dp.Count < sp.Count)
                    {
                        addErr(string.Format("{0}[{1}]: <pronoun> count too low (eng={2}, fra={3})", pair.Name, i, sp.Count, dp.Count));
                    }
                    else if (openP != closeP || openP != dp.Count)
                    {
                        addErr(string.Format("{0}[{1}]: unbalanced <pronoun> tags (open={2}, close={3}, matched={4})", pair.Name, i, openP, closeP, dp.Count));
                    }
                    else
                    {
                        foreach (Match m in dp)
                        {
                            string[] parts = m.Groups[1].Value.Split('|');
                            if (parts.Length != 2)
                                addErr(string.Format("{0}[{1}]: <pronoun> must have single '|', got: {2}", pair.Name, i, m.Value));
                            else if (string.IsNullOrWhiteSpace(parts[0]) || string.IsNullOrWhiteSpace(parts[1]))
                                addErr(string.Format("{0}[{1}]: <pronoun> has empty side: {2}", pair.Name, i, m.Value));
                        }
                    }

                    // 4. <eu_grammar attr>A|B</eu_grammar>: count + attribute + single '|' + non-empty sides
                    var se = RxEuGrammar.Matches(engVal);
                    var de = RxEuGrammar.Matches(fraVal);
                    if (se.Count != de.Count)
                    {
                        addErr(string.Format("{0}[{1}]: <eu_grammar> count mismatch (eng={2}, fra={3})", pair.Name, i, se.Count, de.Count));
                    }
                    else
                    {
                        for (int g = 0; g < se.Count; g++)
                        {
                            if (se[g].Groups[1].Value != de[g].Groups[1].Value)
                                addErr(string.Format("{0}[{1}]: <eu_grammar> attr mismatch: '{2}' vs '{3}'", pair.Name, i, se[g].Groups[1].Value, de[g].Groups[1].Value));
                            string[] parts = de[g].Groups[2].Value.Split('|');
                            if (parts.Length != 2)
                                addErr(string.Format("{0}[{1}]: <eu_grammar> must have single '|', got: {2}", pair.Name, i, de[g].Value));
                            else if (parts[0].Length == 0 || parts[1].Length == 0)
                                addErr(string.Format("{0}[{1}]: <eu_grammar> has empty side: {2}", pair.Name, i, de[g].Value));
                        }
                    }

                    // 5. Printf specifiers (excluding inside {{...}})
                    string engNoM = RxMustache.Replace(engVal, "");
                    string fraNoM = RxMustache.Replace(fraVal, "");
                    if (!DictEquals(CountMatches(RxPrintf, engNoM), CountMatches(RxPrintf, fraNoM), out diff))
                        addErr(string.Format("{0}[{1}]: printf mismatch: {2}", pair.Name, i, diff));
                }
            }

            if (errors > 0)
                throw new Exception(string.Format("{0} markup/placeholder errors across {1} strings. Samples:\n    {2}",
                    errors, nonEmptyChecked, string.Join("\n    ", sampleErrors.ToArray())));

            detail = string.Format("{0} non-empty FRA strings checked against ENG: 0 placeholder/color/pronoun/eu_grammar/printf errors", nonEmptyChecked);
        }

        // TEST 8: No mojibake (U+FFFD), zero-width space (U+200B), raw \0/control chars (except \n/\r, and game-native \t matching ENG), and ArticleString.bin empty
        void Test_NoMojibakeOrInvisibleChars(out string detail)
        {
            EnsureFraPairsLoaded();
            int fffdCount = 0, zwspCount = 0, ctrlCount = 0, nativeTabCount = 0;
            var samples = new List<string>();
            bool foundArticle = false;
            int articleNonEmpty = -1;

            foreach (var pair in _allFraPairs)
            {
                bool isArticle = pair.Name.EndsWith("/ArticleString.bin", StringComparison.OrdinalIgnoreCase);
                if (isArticle)
                {
                    foundArticle = true;
                    articleNonEmpty = 0;
                }

                for (int i = 0; i < pair.InstFra.Entries.Count; i++)
                {
                    string s = pair.InstFra.Entries[i].Text;
                    if (isArticle && !string.IsNullOrEmpty(s))
                        articleNonEmpty++;

                    string engS = (i < pair.InstEng.Entries.Count) ? pair.InstEng.Entries[i].Text : "";
                    int fraTabs = 0, engTabs = 0;
                    for (int k = 0; k < engS.Length; k++) if (engS[k] == '\t') engTabs++;

                    for (int cIdx = 0; cIdx < s.Length; cIdx++)
                    {
                        char c = s[cIdx];
                        if (c == '\uFFFD')
                        {
                            fffdCount++;
                            if (samples.Count < 10) samples.Add(string.Format("{0}[{1}]: U+FFFD", pair.Name, i));
                        }
                        else if (c == '\u200B')
                        {
                            zwspCount++;
                            if (samples.Count < 10) samples.Add(string.Format("{0}[{1}]: U+200B", pair.Name, i));
                        }
                        else if (c == '\t')
                        {
                            fraTabs++;
                        }
                        else if ((c < 0x20 && c != '\n' && c != '\r') || c == 0x7F || (c >= 0x80 && c <= 0x9F))
                        {
                            ctrlCount++;
                            if (samples.Count < 10) samples.Add(string.Format("{0}[{1}]: ctrl U+{2:X4}", pair.Name, i, (int)c));
                        }
                    }

                    if (fraTabs > 0)
                    {
                        if (fraTabs == engTabs)
                        {
                            nativeTabCount += fraTabs;
                        }
                        else
                        {
                            ctrlCount += fraTabs;
                            if (samples.Count < 10) samples.Add(string.Format("{0}[{1}]: unexpected U+0009 count (fra={2}, eng={3})", pair.Name, i, fraTabs, engTabs));
                        }
                    }
                }
            }

            if (!foundArticle)
                throw new Exception("ArticleString.bin not found among FRA TextBins");

            // Verify JPN and backup FRA ArticleString.bin also have 0 non-empty entries
            int jpnArticleNonEmpty = 0;
            int bakFraArticleNonEmpty = 0;
            foreach (var t in _tables)
            {
                if (!t.FnStr.Equals("ArticleString.bin", StringComparison.OrdinalIgnoreCase)) continue;
                var jpnTb = TextBin.Parse(_crypto.Decrypt(_instData1.Map[Crypto.HashPath("./asset/bulk/" + t.DirStr + "JPN/" + t.FnStr)].RawData));
                var bakFraTb = TextBin.Parse(_crypto.Decrypt(_bakData1.Map[Crypto.HashPath("./asset/bulk/" + t.DirStr + "FRA/" + t.FnStr)].RawData));
                foreach (var e in jpnTb.Entries) if (!string.IsNullOrEmpty(e.Text)) jpnArticleNonEmpty++;
                foreach (var e in bakFraTb.Entries) if (!string.IsNullOrEmpty(e.Text)) bakFraArticleNonEmpty++;
            }

            if (fffdCount > 0 || zwspCount > 0 || ctrlCount > 0 || articleNonEmpty != 0)
            {
                throw new Exception(string.Format("U+FFFD={0}, U+200B={1}, ctrl={2}, ArticleString non-empty={3} (JPN={4}, bakFRA={5}). Samples:\n    {6}",
                    fffdCount, zwspCount, ctrlCount, articleNonEmpty, jpnArticleNonEmpty, bakFraArticleNonEmpty,
                    string.Join("\n    ", samples.ToArray())));
            }

            detail = string.Format("0 U+FFFD, 0 U+200B, 0 illegal control chars ({0} ENG-matched game-native tabs) across 732 files; ArticleString.bin non-empty=0 (JPN={1}, bakFRA={2})",
                nativeTabCount, jpnArticleNonEmpty, bakFraArticleNonEmpty);
        }

        // TEST 9: No French UI leaks, KeyGuideText has Подтвердить/Назад, and Cyrillic coverage >= 96%
        void Test_NoFrenchLeaksAndHighCyrillicCoverage(out string detail)
        {
            EnsureFraPairsLoaded();
            string[] frenchLeaks = {
                "Confirmer",
                "Retour",
                "Paramètres",
                "Continuer",
                "Nouvelle partie",
                "Sauvegarder",
                "Quitter",
                "Langue d'affichage",
                "Charger la partie"
            };

            var leakHits = new List<string>();
            int totalNonEmpty = 0;
            int cyrillicStrings = 0;
            bool keyGuideFound = false;
            bool hasConfirm = false;
            bool hasBack = false;

            foreach (var pair in _allFraPairs)
            {
                bool isKeyGuide = pair.Name.EndsWith("/KeyGuideText.bin", StringComparison.OrdinalIgnoreCase);
                if (isKeyGuide) keyGuideFound = true;

                for (int i = 0; i < pair.InstFra.Entries.Count; i++)
                {
                    string s = pair.InstFra.Entries[i].Text;
                    if (string.IsNullOrEmpty(s)) continue;
                    totalNonEmpty++;

                    bool hasCyr = false;
                    for (int cIdx = 0; cIdx < s.Length; cIdx++)
                    {
                        char c = s[cIdx];
                        if (c >= '\u0400' && c <= '\u04FF')
                        {
                            hasCyr = true;
                            break;
                        }
                    }
                    if (hasCyr) cyrillicStrings++;

                    if (isKeyGuide)
                    {
                        if (s.IndexOf("Подтвердить", StringComparison.OrdinalIgnoreCase) >= 0) hasConfirm = true;
                        if (s.IndexOf("Назад", StringComparison.OrdinalIgnoreCase) >= 0) hasBack = true;
                    }

                    foreach (var fr in frenchLeaks)
                    {
                        if (s.IndexOf(fr, StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            if (leakHits.Count < 15)
                                leakHits.Add(string.Format("{0}[{1}] matched '{2}': \"{3}\"", pair.Name, i, fr, s.Length > 60 ? s.Substring(0, 60) + "..." : s));
                        }
                    }
                }
            }

            if (leakHits.Count > 0)
                throw new Exception(string.Format("Found French UI leaks ({0}):\n    {1}", leakHits.Count, string.Join("\n    ", leakHits.ToArray())));
            if (!keyGuideFound)
                throw new Exception("KeyGuideText.bin not found");
            if (!hasConfirm || !hasBack)
                throw new Exception(string.Format("KeyGuideText.bin missing expected Russian labels: Подтвердить={0}, Назад={1}", hasConfirm, hasBack));

            double coverage = totalNonEmpty > 0 ? (100.0 * cyrillicStrings / totalNonEmpty) : 0.0;
            if (coverage < 96.0)
                throw new Exception(string.Format(CultureInfo.InvariantCulture, "Cyrillic coverage {0:F2}% ({1}/{2}) is below 96.00%", coverage, cyrillicStrings, totalNonEmpty));

            detail = string.Format(CultureInfo.InvariantCulture, "0 French UI leaks; KeyGuideText has Подтвердить & Назад; Cyrillic coverage = {0:F2}% ({1}/{2})",
                coverage, cyrillicStrings, totalNonEmpty);
        }

        // TEST 10: No forbidden glossary terms across all 732 installed FRA TextBins
        void Test_NoForbiddenGlossaryTerms(out string detail)
        {
            EnsureFraPairsLoaded();
            // Forbidden noun "гигант" (mistranslated Titan) in all Russian declensions; excludes adjective "гигантск-" (e.g. "гигантских деревьев", "гигантские стены")
            var rxGigantNoun = new Regex(@"(?<![А-ЯЁа-яё])гигант(?:а|у|ом|е|ы|ов|ам|ами|ах)?(?![А-ЯЁа-яё])", RegexOptions.IgnoreCase | RegexOptions.Compiled);
            var rxGigantAdj = new Regex(@"(?<![А-ЯЁа-яё])гигантск[а-яё]*", RegexOptions.IgnoreCase | RegexOptions.Compiled);

            var forbiddenPatterns = new Tuple<string, Regex>[]
            {
                Tuple.Create("Ханс", new Regex(@"(?<![А-ЯЁа-яё])ханс(?:[ауе]|ом)?(?![А-ЯЁа-яё])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
                Tuple.Create("Ривай", new Regex(@"(?<![А-ЯЁа-яё])рива(?:й|я|ю|ем|е)(?![А-ЯЁа-яё])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
                Tuple.Create("Ливай", new Regex(@"(?<![А-ЯЁа-яё])лива(?:й|я|ю|ем|е)(?![А-ЯЁа-яё])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
                Tuple.Create("Бертольд", new Regex(@"(?<![А-ЯЁа-яё])бертольд[а-яё]*", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
                Tuple.Create("Рейнер", new Regex(@"(?<![А-ЯЁа-яё])рейнер[а-яё]*", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
                Tuple.Create("Ирвин", new Regex(@"(?<![А-ЯЁа-яё])ирвин[а-яё]*", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
                Tuple.Create("Стена Шина", new Regex(@"(?<![А-ЯЁа-яё])стен[а-яё]*\s+шин[аыуе](?![А-ЯЁа-яё])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
                Tuple.Create("ВМЭ", new Regex(@"(?<![А-ЯЁа-яё])вмэ(?![А-ЯЁа-яё])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
                Tuple.Create("Корпус разведки", new Regex(@"(?<![А-ЯЁа-яё])корпус[а-яё]*\s+разведк[а-яё]*", RegexOptions.IgnoreCase | RegexOptions.Compiled))
            };

            int totalHits = 0;
            int allowedGigantAdj = 0;
            var samples = new List<string>();

            foreach (var pair in _allFraPairs)
            {
                for (int i = 0; i < pair.InstFra.Entries.Count; i++)
                {
                    string s = pair.InstFra.Entries[i].Text;
                    if (string.IsNullOrEmpty(s)) continue;

                    allowedGigantAdj += rxGigantAdj.Matches(s).Count;

                    // Check forbidden noun "гигант"
                    foreach (Match m in rxGigantNoun.Matches(s))
                    {
                        totalHits++;
                        if (samples.Count < 20)
                        {
                            string snippet = s.Length > 80 ? s.Substring(0, 80) + "..." : s;
                            samples.Add(string.Format("{0}[{1}] forbidden 'гигант' ('{2}'): \"{3}\"", pair.Name, i, m.Value, snippet.Replace("\n", "\\n")));
                        }
                    }

                    // Check remaining forbidden terms
                    foreach (var fp in forbiddenPatterns)
                    {
                        Match m = fp.Item2.Match(s);
                        if (m.Success)
                        {
                            totalHits++;
                            if (samples.Count < 20)
                            {
                                string snippet = s.Length > 80 ? s.Substring(0, 80) + "..." : s;
                                samples.Add(string.Format("{0}[{1}] forbidden '{2}' ('{3}'): \"{4}\"", pair.Name, i, fp.Item1, m.Value, snippet.Replace("\n", "\\n")));
                            }
                        }
                    }
                }
            }

            if (totalHits > 0)
                throw new Exception(string.Format("Found {0} forbidden glossary term hit(s) (allowed adjective 'гигантск*'={1}):\n    {2}",
                    totalHits, allowedGigantAdj, string.Join("\n    ", samples.ToArray())));

            detail = string.Format("0 forbidden glossary hits across 732 FRA TextBins (allowed adjective 'гигантск*' occurrences: {0})", allowedGigantAdj);
        }

        delegate void TestMethod(out string detail);

        public int RunAll(string gameDir, string projDir)
        {
            Console.WriteLine("AOT3 Russian Localization Automated Test Suite");
            Console.WriteLine("  GameDir: " + gameDir);
            Console.WriteLine("  ProjDir: " + projDir);
            Console.WriteLine();

            LoadContext(gameDir, projDir);

            var tests = new Tuple<string, TestMethod>[]
            {
                Tuple.Create("Test_CryptoRoundTripAllRemainders", (TestMethod)Test_CryptoRoundTripAllRemainders),
                Tuple.Create("Test_FnvHashAndKnownEntries", (TestMethod)Test_FnvHashAndKnownEntries),
                Tuple.Create("Test_ArcContainerIntegrity", (TestMethod)Test_ArcContainerIntegrity),
                Tuple.Create("Test_NonFraLanguagesUntouchedExceptLangLabel", (TestMethod)Test_NonFraLanguagesUntouchedExceptLangLabel),
                Tuple.Create("Test_LanguageSelectorAllNineLanguages", (TestMethod)Test_LanguageSelectorAllNineLanguages),
                Tuple.Create("Test_All732FraTextBinsBinaryAndMetadataParity", (TestMethod)Test_All732FraTextBinsBinaryAndMetadataParity),
                Tuple.Create("Test_PlaceholderAndMarkupParityBinary", (TestMethod)Test_PlaceholderAndMarkupParityBinary),
                Tuple.Create("Test_NoMojibakeOrInvisibleChars", (TestMethod)Test_NoMojibakeOrInvisibleChars),
                Tuple.Create("Test_NoFrenchLeaksAndHighCyrillicCoverage", (TestMethod)Test_NoFrenchLeaksAndHighCyrillicCoverage),
                Tuple.Create("Test_NoForbiddenGlossaryTerms", (TestMethod)Test_NoForbiddenGlossaryTerms)
            };

            int passed = 0, failed = 0;
            for (int i = 0; i < tests.Length; i++)
            {
                string name = tests[i].Item1;
                try
                {
                    string detail;
                    tests[i].Item2(out detail);
                    Console.WriteLine(string.Format("[PASS] {0} -- {1}", name, detail));
                    passed++;
                }
                catch (Exception ex)
                {
                    Console.WriteLine(string.Format("[FAIL] {0} -- {1}", name, ex.Message));
                    failed++;
                }
            }

            Console.WriteLine();
            Console.WriteLine(string.Format("RESULT: {0}/{1} passed, {2} failed.", passed, tests.Length, failed));
            return failed == 0 ? 0 : 1;
        }
    }

    public class Program
    {
        public static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            if (args.Length < 2)
            {
                Console.WriteLine("Usage: Aot3LocTests.exe <gameDir> <projDir>");
                return 2;
            }
            try
            {
                var suite = new TestSuite();
                return suite.RunAll(args[0], args[1]);
            }
            catch (Exception ex)
            {
                Console.WriteLine("[FATAL] " + ex.Message);
                return 2;
            }
        }
    }
}
