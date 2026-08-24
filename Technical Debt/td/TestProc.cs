using System;
using System.Diagnostics;
using System.IO;
class TestProc {
    static void T(string f, string a) {
        try { Process.Start(f, a); Console.WriteLine("STARTED: " + f + " " + a); }
        catch (Exception e) { Console.WriteLine("FAIL [" + f + "]: " + e.Message); }
    }
    static void Main() {
        foreach (var m in new[]{"/tmp/t1","/tmp/t2","/tmp/t3","/tmp/t4"}) try { File.Delete(m); } catch {}
        T("/bin/sh", "-c id > /tmp/t1 2>&1");
        T("/usr/bin/touch", "/tmp/t2");
        T("touch", "/tmp/t3");
        try {
            var psi = new ProcessStartInfo("/bin/sh", "-c id > /tmp/t4 2>&1") { UseShellExecute = false };
            Process.Start(psi); Console.WriteLine("STARTED: psi-noshell");
        } catch (Exception e) { Console.WriteLine("FAIL [psi-noshell]: " + e.Message); }
        System.Threading.Thread.Sleep(1500);
        foreach (var m in new[]{"/tmp/t1","/tmp/t2","/tmp/t3","/tmp/t4"})
            Console.WriteLine(m + ": " + (File.Exists(m) ? "EXISTS" : "missing"));
    }
}
