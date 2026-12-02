using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace AntiHvnc
{
    /// <summary>One outbound block rule this monitor created.</summary>
    public sealed class BlockRule
    {
        public string Name, Path;
    }

    /// <summary>
    /// "Block network": an outbound Windows Firewall rule for one program, created and removed only when the user
    /// clicks (with a confirmation), and only as Administrator. This is the only place the monitor changes the firewall.
    /// Every rule is in the group <see cref="Group"/>; the monitor lists and removes only its own rules, and refuses to
    /// act when another rule has the same name (Windows removes rules by name).
    /// Uses Windows Firewall's own API (HNetCfg.FwPolicy2); no network access.
    /// </summary>
    public static class Firewall
    {
        public const string Group = "HVNC Monitor";
        private const int DirOut = 2, ActionBlock = 0, AllProfiles = 0x7FFFFFFF;
        private const string NeedAdmin = "Changing Windows Firewall needs Administrator rights: use \"Restart as Administrator\" first.";

        /// <summary>Unique, readable rule name: the file name plus a short fingerprint of the full path.</summary>
        public static string RuleName(string path)
        {
            string id;
            using (var sha = SHA256.Create())
                id = string.Concat(sha.ComputeHash(Encoding.UTF8.GetBytes(path.ToLowerInvariant())).Take(4).Select(b => b.ToString("x2")));
            return "HVNC Monitor - block " + System.IO.Path.GetFileName(path) + " (" + id + ")";
        }

        private static object Policy()
        {
            var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (t == null) throw new InvalidOperationException("Windows Firewall is not available on this PC.");
            return Activator.CreateInstance(t);
        }

        private static void Release(object o)
        {
            if (o != null && Marshal.IsComObject(o)) Marshal.ReleaseComObject(o);
        }

        /// <summary>
        /// Reads the firewall once: this monitor's rules, and how many rules (of any group) carry each of their names.
        /// Returns null, or an error text when the firewall could not be read.
        /// </summary>
        private static string Read(out List<BlockRule> ours, out Dictionary<string, int> sameName)
        {
            ours = new List<BlockRule>();
            sameName = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var all = new List<Tuple<string, string, string>>();   // name, group, program
            object policy = null, rules = null;
            try
            {
                policy = Policy();
                rules = ((dynamic)policy).Rules;
                foreach (dynamic r in (dynamic)rules)
                {
                    try { all.Add(Tuple.Create((string)r.Name, r.Grouping as string, r.ApplicationName as string)); }
                    finally { Release((object)r); }
                }
            }
            catch (Exception ex) { return "Could not read Windows Firewall: " + ex.Message; }
            finally { Release(rules); Release(policy); }

            foreach (var r in all.Where(x => x.Item2 == Group)) ours.Add(new BlockRule { Name = r.Item1, Path = r.Item3 });
            var names = new HashSet<string>(ours.Select(o => o.Name), StringComparer.OrdinalIgnoreCase);
            foreach (var r in all.Where(x => x.Item1 != null && names.Contains(x.Item1)))
                sameName[r.Item1] = sameName.TryGetValue(r.Item1, out int n) ? n + 1 : 1;
            return null;
        }

        /// <summary>The block rules this monitor created; null and an error text when the firewall cannot be read.</summary>
        public static List<BlockRule> List(out string error)
        {
            error = Read(out var ours, out _);
            return error == null ? ours : null;
        }

        /// <summary>The block rules this monitor created (empty if the firewall cannot be read).</summary>
        public static List<BlockRule> List() => List(out _) ?? new List<BlockRule>();

        public static bool IsBlocked(string path) =>
            !string.IsNullOrEmpty(path) && List().Any(r => string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase));

        /// <summary>Adds an outbound block rule for <paramref name="path"/>. Needs Administrator. Returns null or an error text.</summary>
        public static string Block(string path)
        {
            if (string.IsNullOrEmpty(path) || !System.IO.Path.IsPathRooted(path)) return "This row has no program file to block.";
            string name = RuleName(path);
            string error = Read(out var ours, out _);
            if (error != null) return error;
            if (CountByName(name, out int total) is string e) return e;
            if (ours.Any(r => string.Equals(r.Name, name, StringComparison.OrdinalIgnoreCase))) return null;   // already blocked
            if (total > 0) return Foreign(name);

            object policy = null, rule = null, rules = null;
            try
            {
                policy = Policy();
                rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule"));
                dynamic r = rule;
                r.Name = name;
                r.Description = "Created by HVNC Monitor when you clicked Block network. Blocks all outgoing connections of " + path +
                                ". Remove it in HVNC Monitor (Settings > Blocked programs) or in Windows Defender Firewall.";
                r.ApplicationName = path;
                r.Grouping = Group;
                r.Direction = DirOut;
                r.Action = ActionBlock;
                r.Profiles = AllProfiles;
                r.Enabled = true;
                rules = ((dynamic)policy).Rules;
                ((dynamic)rules).Add(rule);
                return null;
            }
            catch (UnauthorizedAccessException) { return NeedAdmin; }
            catch (COMException ex) when ((uint)ex.HResult == 0x80070005) { return NeedAdmin; }
            catch (Exception ex) { return "Windows Firewall refused the rule: " + ex.Message; }
            finally { Release(rules); Release(rule); Release(policy); }
        }

        /// <summary>
        /// Removes one of this monitor's rules. Refuses when a rule of another group has the same name (Windows would
        /// remove both). Returns null (removed, or nothing of ours to remove) or an error text.
        /// </summary>
        public static string Remove(string ruleName)
        {
            string error = Read(out var ours, out var sameName);
            if (error != null) return error;
            int mine = ours.Count(r => string.Equals(r.Name, ruleName, StringComparison.OrdinalIgnoreCase));
            if (mine == 0) return null;   // already gone, or not ours: nothing is touched
            if (sameName.TryGetValue(ruleName, out int total) && total > mine) return Foreign(ruleName);

            object policy = null, rules = null;
            try
            {
                policy = Policy();
                rules = ((dynamic)policy).Rules;
                ((dynamic)rules).Remove(ruleName);
                return null;
            }
            catch (UnauthorizedAccessException) { return NeedAdmin; }
            catch (COMException ex) when ((uint)ex.HResult == 0x80070005) { return NeedAdmin; }
            catch (Exception ex) { return "Windows Firewall refused: " + ex.Message; }
            finally { Release(rules); Release(policy); }
        }

        /// <summary>Removes the rule for a program path, if this monitor created one. Returns null or an error text.</summary>
        public static string Unblock(string path)
        {
            var list = List(out string error);
            if (error != null) return error;
            var r = list.FirstOrDefault(x => string.Equals(x.Path, path, StringComparison.OrdinalIgnoreCase));
            return r == null ? null : Remove(r.Name);
        }

        /// <summary>How many rules of any group have this name (the name may not be one of ours yet).</summary>
        private static string CountByName(string name, out int total)
        {
            total = 0;
            object policy = null, rules = null;
            try
            {
                policy = Policy();
                rules = ((dynamic)policy).Rules;
                foreach (dynamic r in (dynamic)rules)
                {
                    try { if (string.Equals((string)r.Name, name, StringComparison.OrdinalIgnoreCase)) total++; }
                    finally { Release((object)r); }
                }
                return null;
            }
            catch (Exception ex) { return "Could not read Windows Firewall: " + ex.Message; }
            finally { Release(rules); Release(policy); }
        }

        private static string Foreign(string name) =>
            "Windows Firewall already has a rule named \"" + name + "\" that HVNC Monitor did not create. Nothing was changed.";
    }
}
