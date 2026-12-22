using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace Aot3RuInstaller
{
    /// <summary>
    /// Locates the archive AES-256 key, CBC IV and 19x16 tail table inside AOT3.exe.
    ///
    /// Every game update relinks AOT3.exe and moves these constants, so fixed file offsets only work
    /// for one build. The known offsets are tried first; otherwise the constants are found by content,
    /// using the structure of encrypted TextBin files as known plaintext:
    ///   1. Key  - CBC block 1 decrypts without the IV and must hold a sane first string offset.
    ///   2. IV   - the entry table gives the plaintext count/poolSize, hence the first 8 IV bytes.
    ///   3. Tail - every TextBin ends with a NUL byte, each one fixing one byte of the table.
    /// </summary>
    public sealed class Aot3KeyFinder
    {
        public const int KeySize = 32;
        public const int IvSize = 16;
        public const int TailSize = 304;
        private const int MinTailBytesKnown = 8;
        private const int ScanChunk = 1 << 18;

        // { key, IV, tail } file offsets for known builds of AOT3.exe.
        private static readonly long[][] KnownOffsets = {
            new long[] { 0x3F2B3F4, 0x362E660, 0x362E310 } // December 2026 release, before Ver01.04.00
        };

        public byte[] Key;
        public byte[] Iv;
        public byte[] Tail;
        public long KeyOffset;
        public long IvOffset;
        public long TailOffset;

        private readonly byte[] _exe;
        private readonly List<byte[]> _samples;

        /// <param name="samples">Encrypted files known to be TextBins.</param>
        /// <param name="allEntries">Every encrypted entry of the archive (TextBins are picked out by size).</param>
        public Aot3KeyFinder(byte[] exe, List<byte[]> samples, IEnumerable<byte[]> allEntries)
        {
            _exe = exe;
            _samples = samples.FindAll(s => s.Length >= 64);
            if (_samples.Count < 3)
                throw new InvalidDataException(
                    "В data1.arc не найдены таблицы TitleMenuText: структура архива изменилась или файл повреждён.");

            if (TryKnownOffsets(allEntries)) return;
            FindKey();
            byte[] ivHead = DeriveIvHead();
            FindTail(CollectTailBytes(allEntries, ivHead));
            FindIv(ivHead);
        }

        private bool TryKnownOffsets(IEnumerable<byte[]> allEntries)
        {
            foreach (var known in KnownOffsets)
            {
                if (known[0] + KeySize > _exe.Length || known[1] + IvSize > _exe.Length || known[2] + TailSize > _exe.Length)
                    continue;
                AcceptKey((int)known[0]);
                AcceptIv(known[1]);
                AcceptTail(known[2]);
                var crypto = new Aot3Crypto(Key, Iv, Tail);
                if (!_samples.TrueForAll(s => IsTextBin(crypto.Decrypt(s)))) continue;

                // A wrong tail table still yields parseable files with garbled last bytes, so check it separately.
                int[] tail = CollectTailBytes(allEntries, Iv);
                if (IsTailAt(known[2], KnownPositions(tail), tail)) return true;
            }
            return false;
        }

        private static bool IsTextBin(byte[] plain)
        {
            try { TextBin.Parse(plain); return true; }
            catch (InvalidDataException) { return false; }
        }

        // ---- Key ------------------------------------------------------------------------------

        private void FindKey()
        {
            // Real keys look random, so check high-entropy windows first and the rest only if needed.
            int found = ScanForKey(20, 33);
            if (found < 0) found = ScanForKey(6, 20);
            if (found < 0)
                throw new InvalidDataException(
                    "Не удалось найти ключ архивов в AOT3.exe. Файлы игры не изменены. Выполните «Проверить целостность " +
                    "файлов игры» в Steam и повторите; если не поможет — нужна новая версия русификатора.");
            AcceptKey(found);
        }

        private int ScanForKey(int minDistinct, int maxDistinct)
        {
            int last = _exe.Length - KeySize;
            int found = -1;
            object gate = new object();
            Parallel.For(0, last / ScanChunk + 1, (chunk, state) =>
            {
                var rk = new uint[60];
                int end = Math.Min(last, (chunk + 1) * ScanChunk - 1);
                for (int off = chunk * ScanChunk; off <= end; off += 4)
                {
                    int distinct = CountDistinct(_exe, off);
                    if (distinct < minDistinct || distinct >= maxDistinct) continue;
                    if (!IsKeyAt(off, rk)) continue;
                    lock (gate) { if (found < 0 || off < found) found = off; }
                    state.Stop();
                    return;
                }
            });
            return found;
        }

        private static int CountDistinct(byte[] b, int off)
        {
            ulong m0 = 0, m1 = 0, m2 = 0, m3 = 0;
            int n = 0;
            for (int i = off; i < off + KeySize; i++)
            {
                ulong bit = 1UL << (b[i] & 63);
                switch (b[i] >> 6)
                {
                    case 0: if ((m0 & bit) == 0) { m0 |= bit; n++; } break;
                    case 1: if ((m1 & bit) == 0) { m1 |= bit; n++; } break;
                    case 2: if ((m2 & bit) == 0) { m2 |= bit; n++; } break;
                    default: if ((m3 & bit) == 0) { m3 |= bit; n++; } break;
                }
            }
            return n;
        }

        private bool IsKeyAt(int off, uint[] rk)
        {
            for (int i = 0; i < 8; i++) rk[i] = BitConverter.ToUInt32(_exe, off + i * 4);
            MiniAes.ExpandKey(rk);
            foreach (var s in _samples)
            {
                // Block 1 holds entry 0: { id, stringOffset, ... }, the offset being relative to its own field.
                uint rel = Swap(MiniAes.DecryptWord1(rk, s, 16) ^ ReadBE(s, 4));
                if (rel < 16 || rel >= (uint)(s.Length - 20)) return false;
            }
            byte[] key = KeyFromExe(off);
            foreach (var s in _samples)
            {
                int count, pool;
                if (!TryReadLayout(key, s, out count, out pool)) return false;
            }
            return true;
        }

        private byte[] KeyFromExe(int off)
        {
            // Stored as eight 32-bit words with reversed byte order.
            var key = new byte[KeySize];
            for (int i = 0; i < KeySize; i++) key[i] = _exe[off + (i ^ 3)];
            return key;
        }

        private void AcceptKey(int off)
        {
            Key = KeyFromExe(off);
            KeyOffset = off;
        }

        /// <summary>Recovers count/poolSize of a TextBin from its entry table alone (header needs the IV).</summary>
        private static bool TryReadLayout(byte[] key, byte[] enc, out int count, out int pool)
        {
            count = pool = 0;
            int full = enc.Length / 16 * 16;
            byte[] d = DecryptCbcZeroIv(key, enc, full);
            int firstString = enc.Length;
            int eo = 16;
            for (; eo + 20 <= firstString; eo += 20) // stops at the string pool, tolerating a few padding bytes
            {
                if (eo + 8 > full) return false;
                long str = eo + 4L + BitConverter.ToInt32(d, eo + 4);
                if (str < eo + 20 || str >= enc.Length) return false;
                if (str < firstString) firstString = (int)str;
            }
            if (eo == 16) return false;
            count = (eo - 16) / 20;
            pool = enc.Length - eo;
            return true;
        }

        private static byte[] DecryptCbcZeroIv(byte[] key, byte[] data, int length)
        {
            var result = new byte[length];
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                aes.IV = new byte[16];
                using (var dec = aes.CreateDecryptor())
                    dec.TransformBlock(data, 0, length, result, 0);
            }
            return result;
        }

        // ---- IV -------------------------------------------------------------------------------

        private byte[] DeriveIvHead()
        {
            byte[] head = null;
            foreach (var s in _samples)
            {
                int count, pool;
                TryReadLayout(Key, s, out count, out pool);
                byte[] b = DecryptCbcZeroIv(Key, s, 16);
                var h = BitConverter.GetBytes(
                    BitConverter.ToUInt64(b, 0) ^ ((uint)count | ((ulong)(uint)pool << 32)));
                if (head == null) head = h;
                else if (BitConverter.ToUInt64(head, 0) != BitConverter.ToUInt64(h, 0))
                    throw new InvalidDataException("Формат текстовых таблиц в data1.arc изменился. Файлы игры не изменены.");
            }
            return head;
        }

        private void FindIv(byte[] head)
        {
            // The constants sit next to each other, so of several matches take the one nearest to the tail table.
            long best = -1;
            for (int off = 0; off <= _exe.Length - IvSize; off++)
                if (_exe[off] == head[0] && MatchesAt(head, off, IvSize) &&
                    (best < 0 || Math.Abs(off - TailOffset) < Math.Abs(best - TailOffset)))
                    best = off;
            if (best < 0)
                throw new InvalidDataException("Не удалось найти вектор инициализации в AOT3.exe. Файлы игры не изменены.");
            AcceptIv(best);
        }

        private bool MatchesAt(byte[] pattern, long off, int required)
        {
            if (off + required > _exe.Length) return false;
            for (int i = 0; i < pattern.Length; i++)
                if (_exe[off + i] != pattern[i]) return false;
            return true;
        }

        private void AcceptIv(long off)
        {
            Iv = new byte[IvSize];
            Buffer.BlockCopy(_exe, (int)off, Iv, 0, IvSize);
            IvOffset = off;
        }

        // ---- Tail table -----------------------------------------------------------------------

        /// <summary>
        /// Returns the known bytes of the tail table; -1 marks the bytes no file reveals. Bytes confirmed by
        /// a single file are used only if there is nothing better, so one odd file cannot spoil the search.
        /// </summary>
        private int[] CollectTailBytes(IEnumerable<byte[]> allEntries, byte[] ivHead)
        {
            var votes = new int[TailSize, 256];

            var rk = new uint[60];
            for (int i = 0; i < 8; i++) rk[i] = ReadBE(Key, i * 4);
            MiniAes.ExpandKey(rk);
            uint iv0 = ReadBE(ivHead, 0), iv1 = ReadBE(ivHead, 4);

            foreach (var e in allEntries)
            {
                int rem = e.Length % 16;
                if (rem == 0 || e.Length < 32) continue;
                uint count = Swap(MiniAes.DecryptWord0(rk, e, 0) ^ iv0);
                uint pool = Swap(MiniAes.DecryptWord1(rk, e, 0) ^ iv1);
                if (count == 0 || pool == 0 || 16L + 20L * count + pool != e.Length) continue;

                int full = e.Length - rem;
                int prev = rem == 1 ? e[full - 16] : e[e.Length - 2];
                int pos = prev % 19 * 16 + rem - 1;
                int value = e[e.Length - 1] ^ e[full - 16 + rem - 1];
                votes[pos, value]++;
            }

            int[] confirmed = PickBytes(votes, 2);
            return KnownPositions(confirmed).Count >= MinTailBytesKnown ? confirmed : PickBytes(votes, 1);
        }

        private static int[] PickBytes(int[,] votes, int minVotes)
        {
            var known = new int[TailSize];
            for (int i = 0; i < TailSize; i++)
            {
                known[i] = -1;
                int best = minVotes - 1;
                for (int v = 0; v < 256; v++)
                    if (votes[i, v] > best) { best = votes[i, v]; known[i] = v; }
            }
            return known;
        }

        private static List<int> KnownPositions(int[] known)
        {
            var positions = new List<int>();
            for (int i = 0; i < known.Length; i++) if (known[i] >= 0) positions.Add(i);
            return positions;
        }

        private void FindTail(int[] known)
        {
            var positions = KnownPositions(known);
            if (positions.Count < MinTailBytesKnown)
                throw new InvalidDataException("В data1.arc слишком мало текстовых таблиц для проверки шифрования.");

            for (long off = 0; off <= _exe.Length - TailSize; off++)
                if (IsTailAt(off, positions, known)) { AcceptTail(off); return; }
            throw new InvalidDataException("Не удалось найти таблицу шифрования в AOT3.exe. Файлы игры не изменены.");
        }

        private bool IsTailAt(long off, List<int> positions, int[] known)
        {
            if (off + TailSize > _exe.Length) return false;
            for (int i = 0; i < positions.Count; i++)
                if (_exe[off + positions[i]] != known[positions[i]]) return false;
            return true;
        }

        private void AcceptTail(long off)
        {
            Tail = new byte[TailSize];
            Buffer.BlockCopy(_exe, (int)off, Tail, 0, TailSize);
            TailOffset = off;
        }

        private static uint ReadBE(byte[] b, int off)
        {
            return ((uint)b[off] << 24) | ((uint)b[off + 1] << 16) | ((uint)b[off + 2] << 8) | b[off + 3];
        }

        private static uint Swap(uint v)
        {
            return (v >> 24) | ((v >> 8) & 0xFF00U) | ((v << 8) & 0xFF0000U) | (v << 24);
        }

        /// <summary>
        /// Single-block AES-256 decryption that allocates nothing: the key scan tries millions of keys,
        /// and creating a System.Security.Cryptography transform for each would take minutes.
        /// </summary>
        private static class MiniAes
        {
            private static readonly byte[] Sbox = new byte[256];
            private static readonly byte[] Inv = new byte[256];
            private static readonly uint[] D0 = new uint[256];
            private static readonly uint[] D1 = new uint[256];
            private static readonly uint[] D2 = new uint[256];
            private static readonly uint[] D3 = new uint[256];

            static MiniAes()
            {
                // S-box: walk p over all non-zero field elements while q tracks its inverse.
                byte p = 1, q = 1;
                do
                {
                    p = (byte)(p ^ (p << 1) ^ ((p & 0x80) != 0 ? 0x1B : 0));
                    q ^= (byte)(q << 1);
                    q ^= (byte)(q << 2);
                    q ^= (byte)(q << 4);
                    if ((q & 0x80) != 0) q ^= 0x09;
                    Sbox[p] = (byte)(q ^ Rotl(q, 1) ^ Rotl(q, 2) ^ Rotl(q, 3) ^ Rotl(q, 4) ^ 0x63);
                } while (p != 1);
                Sbox[0] = 0x63;

                for (int i = 0; i < 256; i++) Inv[Sbox[i]] = (byte)i;
                for (int i = 0; i < 256; i++)
                {
                    int x2 = Double(i), x4 = Double(x2), x8 = Double(x4);
                    uint w = ((uint)(x8 ^ x4 ^ x2) << 24) | ((uint)(x8 ^ i) << 16) |
                             ((uint)(x8 ^ x4 ^ i) << 8) | (uint)(x8 ^ x2 ^ i);
                    D0[i] = w;
                    D1[i] = (w >> 8) | (w << 24);
                    D2[i] = (w >> 16) | (w << 16);
                    D3[i] = (w >> 24) | (w << 8);
                }
            }

            private static int Rotl(byte v, int n) { return ((v << n) | (v >> (8 - n))) & 0xFF; }
            private static int Double(int v) { return ((v << 1) ^ ((v & 0x80) != 0 ? 0x11B : 0)) & 0xFF; }

            private static uint SubWord(uint w)
            {
                return ((uint)Sbox[w >> 24] << 24) | ((uint)Sbox[(w >> 16) & 0xFF] << 16) |
                       ((uint)Sbox[(w >> 8) & 0xFF] << 8) | Sbox[w & 0xFF];
            }

            /// <summary>Expands rk[0..7] (big-endian key words) to the full 60-word schedule.</summary>
            public static void ExpandKey(uint[] rk)
            {
                uint rcon = 0x01000000U;
                for (int i = 8; i < 60; i++)
                {
                    uint t = rk[i - 1];
                    if ((i & 7) == 0) { t = SubWord((t << 8) | (t >> 24)) ^ rcon; rcon <<= 1; }
                    else if ((i & 7) == 4) t = SubWord(t);
                    rk[i] = rk[i - 8] ^ t;
                }
            }

            private static uint InvSubShift(uint a, uint b, uint c, uint d)
            {
                return ((uint)Inv[a >> 24] << 24) | ((uint)Inv[(b >> 16) & 0xFF] << 16) |
                       ((uint)Inv[(c >> 8) & 0xFF] << 8) | Inv[d & 0xFF];
            }

            private static uint InvMix(uint t)
            {
                return D0[t >> 24] ^ D1[(t >> 16) & 0xFF] ^ D2[(t >> 8) & 0xFF] ^ D3[t & 0xFF];
            }

            public static uint DecryptWord0(uint[] rk, byte[] b, int off) { return Decrypt(rk, b, off, 0); }
            public static uint DecryptWord1(uint[] rk, byte[] b, int off) { return Decrypt(rk, b, off, 1); }

            private static uint Decrypt(uint[] rk, byte[] b, int off, int word)
            {
                uint s0 = ReadBE(b, off) ^ rk[56];
                uint s1 = ReadBE(b, off + 4) ^ rk[57];
                uint s2 = ReadBE(b, off + 8) ^ rk[58];
                uint s3 = ReadBE(b, off + 12) ^ rk[59];
                for (int r = 52; r > 0; r -= 4)
                {
                    uint t0 = InvMix(InvSubShift(s0, s3, s2, s1) ^ rk[r]);
                    uint t1 = InvMix(InvSubShift(s1, s0, s3, s2) ^ rk[r + 1]);
                    uint t2 = InvMix(InvSubShift(s2, s1, s0, s3) ^ rk[r + 2]);
                    uint t3 = InvMix(InvSubShift(s3, s2, s1, s0) ^ rk[r + 3]);
                    s0 = t0; s1 = t1; s2 = t2; s3 = t3;
                }
                return word == 0
                    ? InvSubShift(s0, s3, s2, s1) ^ rk[0]
                    : InvSubShift(s1, s0, s3, s2) ^ rk[1];
            }
        }
    }
}
