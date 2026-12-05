namespace C2H6O.Cloud;

/// <summary>
/// 传统数字验证码：5x7 点阵放大，逐位随机倾斜、随机纵向偏移，叠干扰线、噪点和背景条纹，
/// 直接输出 24 位 BMP。不引入任何绘图库——Linux 上的 System.Drawing 要 libgdiplus，
/// 为四个数字背一个原生依赖不值得。
///
/// 图片是位图，响应里没有任何文字，答案只在服务端。
/// </summary>
public static class Digits
{
    private const int Scale = 8;
    private const int W = 272;
    private const int H = 80;

    private static readonly byte[][] Glyph =
    {
        new byte[] { 0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E },
        new byte[] { 0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E },
        new byte[] { 0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F },
        new byte[] { 0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E },
        new byte[] { 0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02 },
        new byte[] { 0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E },
        new byte[] { 0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E },
        new byte[] { 0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08 },
        new byte[] { 0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E },
        new byte[] { 0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C },
    };

    public static byte[] Render(int[] digits)
    {
        var px = new byte[W * H * 3];
        var rnd = Random.Shared;

        // 底色：极浅的斜向条纹，压掉纯白背景的锐利边缘
        for (var y = 0; y < H; y++)
            for (var x = 0; x < W; x++)
            {
                var v = 234 + (x + y * 2) % 10;
                Put(px, x, y, (byte)v, (byte)(v + 2), (byte)(v + 9));
            }
        for (var i = 0; i < 5; i++)
        {
            var y0 = rnd.Next(6, H - 6);
            var amp = rnd.Next(2, 5);
            var ph = rnd.Next(0, 6);
            for (var x = 0; x < W; x++)
                Put(px, x, y0 + (int)(amp * Math.Sin(x / 22.0 + ph)), 203, 209, 220);
        }

        // 数字：逐位独立取倾斜量和纵向偏移，避免排列得像印刷体
        for (var d = 0; d < digits.Length; d++)
        {
            var g = Glyph[digits[d] % 10];
            var x0 = 20 + d * 62 + rnd.Next(-2, 3);
            var y0 = 12 + rnd.Next(-3, 4);
            var skew = (rnd.NextDouble() - 0.5) * 0.22;
            var r = (byte)rnd.Next(28, 66);
            var gr = (byte)rnd.Next(38, 78);
            var b = (byte)rnd.Next(88, 148);

            for (var row = 0; row < 7; row++)
            {
                var bits = g[row];
                var shift = (int)Math.Round((row - 3) * skew * Scale);
                for (var c = 0; c < 5; c++)
                {
                    if ((bits & (1 << (4 - c))) == 0) continue;
                    for (var sy = 0; sy < Scale; sy++)
                        for (var sx = 0; sx < Scale; sx++)
                            Put(px, x0 + c * Scale + sx + shift, y0 + row * Scale + sy, b, gr, r);
                }
            }
        }

        // 噪点
        for (var i = 0; i < 240; i++)
            Put(px, rnd.Next(W), rnd.Next(H),
                (byte)rnd.Next(175, 220), (byte)rnd.Next(175, 220), (byte)rnd.Next(190, 230));

        // 干扰线：压在数字上，断开字形轮廓
        for (var i = 0; i < 3; i++)
        {
            var y1 = rnd.Next(6, H - 6);
            var y2 = rnd.Next(6, H - 6);
            var cr = (byte)rnd.Next(150, 195);
            var cg = (byte)rnd.Next(160, 205);
            var cb = (byte)rnd.Next(185, 225);
            for (var x = 0; x < W; x++)
            {
                var yy = y1 + (y2 - y1) * x / W;
                Put(px, x, yy, cb, cg, cr);
            }
        }

        return Bmp(px);
    }

    private static void Put(byte[] px, int x, int y, byte b, byte g, byte r)
    {
        if (x < 0 || y < 0 || x >= W || y >= H) return;
        var i = (y * W + x) * 3;
        px[i] = b;
        px[i + 1] = g;
        px[i + 2] = r;
    }

    private static byte[] Bmp(byte[] px)
    {
        var rowRaw = W * 3;
        var rowPad = (rowRaw + 3) / 4 * 4;
        var size = 54 + rowPad * H;
        var file = new byte[size];

        file[0] = 0x42;
        file[1] = 0x4D;
        BitConverter.GetBytes(size).CopyTo(file, 2);
        BitConverter.GetBytes(54).CopyTo(file, 10);
        BitConverter.GetBytes(40).CopyTo(file, 14);
        BitConverter.GetBytes(W).CopyTo(file, 18);
        BitConverter.GetBytes(H).CopyTo(file, 22);
        BitConverter.GetBytes((short)1).CopyTo(file, 26);
        BitConverter.GetBytes((short)24).CopyTo(file, 28);
        BitConverter.GetBytes(rowPad * H).CopyTo(file, 34);

        // BMP 像素自下而上
        for (var y = 0; y < H; y++)
            Buffer.BlockCopy(px, (H - 1 - y) * rowRaw, file, 54 + y * rowPad, rowRaw);

        return file;
    }
}
