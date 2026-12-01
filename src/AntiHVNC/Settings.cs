using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace AntiHvnc
{
    /// <summary>
    /// User settings, stored as settings.json next to AntiHVNC.exe (like trusted.json and logs\).
    /// A missing or damaged file simply means the defaults.
    /// </summary>
    [DataContract]
    public sealed class AppSettings
    {
        public const string FileName = "settings.json";

        /// <summary>Windows notification for every new red (suspicious) finding.</summary>
        [DataMember(Name = "notifyRed")] public bool NotifyRed;
        /// <summary>Windows notification for new orange (unknown) findings too.</summary>
        [DataMember(Name = "notifyOrange")] public bool NotifyOrange;
        /// <summary>Closing the window keeps the monitor running in the tray.</summary>
        [DataMember(Name = "keepRunningInTray")] public bool KeepRunningInTray;

        public AppSettings() { SetDefaults(); }

        // DataContractJsonSerializer does not run constructors: give fields missing from the file their defaults.
        [OnDeserializing] private void OnDeserializing(StreamingContext c) => SetDefaults();

        private void SetDefaults()
        {
            NotifyRed = true;
            NotifyOrange = false;
            KeepRunningInTray = true;
        }

        public static AppSettings Load(string dir)
        {
            try
            {
                string f = Path.Combine(dir, FileName);
                if (!File.Exists(f)) return new AppSettings();
                var ser = new DataContractJsonSerializer(typeof(AppSettings));
                using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(File.ReadAllText(f, Encoding.UTF8))))
                    return (AppSettings)ser.ReadObject(ms) ?? new AppSettings();
            }
            catch (Exception) { return new AppSettings(); }
        }

        public void Save(string dir)
        {
            var ser = new DataContractJsonSerializer(typeof(AppSettings));
            string json;
            using (var ms = new MemoryStream())
            {
                ser.WriteObject(ms, this);
                json = Encoding.UTF8.GetString(ms.ToArray());
            }
            Directory.CreateDirectory(dir);
            string target = Path.Combine(dir, FileName), tmp = target + ".tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            if (File.Exists(target)) File.Replace(tmp, target, null);
            else File.Move(tmp, target);
        }
    }
}
