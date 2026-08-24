using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;

class DeserTest {
    static void Main(string[] args) {
        var bf = new BinaryFormatter();
        using (var fs = File.OpenRead(args[0])) {
            object o = bf.Deserialize(fs);
            Console.WriteLine("[+] deserialized: " + o.GetType());
            Console.WriteLine("[*] as byte[] = " + (o as byte[]));
        }
        Console.WriteLine("[*] marker exists: " + File.Exists("/tmp/mono_pwned"));
        if (File.Exists("/tmp/mono_pwned"))
            Console.WriteLine("[+] PWNED:\n" + File.ReadAllText("/tmp/mono_pwned"));
    }
}
