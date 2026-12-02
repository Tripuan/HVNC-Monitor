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
    /// Every rule is in the group <see cref="Group"/>, so the monitor lists and removes only its own rules.
    /// Uses Windows Firewall's own API (HNetCfg.FwPolicy2); no network access.
    /// </summary>
    public static class Firewall
    {
        public const string Group = "HVNC Monitor";
        private const int DirOut = 2, ActionBlock = 0, AllProfiles = 0x7FFFFFFF;

        /// <summary>Unique, readable rule name: the file name plus a short fingerprint of the full path.</summary>
        public static string RuleName(string path)
        {
            string id;
            using (var sha = SHA256.Create())
                id = string.Concat(sha.ComputeHash(Encoding.UTF8.GetBytes(path.ToLowerInvariant())).Take(4).Select(b => b.ToString("x2")));
            return "HVNC Monitor - block " + System.IO.Path.GetFileName(path) + " (" + id + ")";
        }

        private static dynamic Policy()
        {
            var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (t == null) throw new InvalidOperationException("Windows Firewall is not available on this PC.");
            return Activator.CreateInstance(t);
        }

        /// <summary>The block rules this monitor created (empty if the firewall cannot be read).</summary>
        public static List<BlockRule> List()
        {
            var list = new List<BlockRule>();
            object policy = null;
            try
            {
                policy = Policy();
                dynamic p = policy;
                foreach (dynamic r in p.Rules)
                {
                    try
                    {
                        if (r.Grouping as string == Group)
                            list.Add(new BlockRule { Name = r.Name, Path = r.ApplicationName });
                    }
                    finally { if (Marshal.IsComObject(r)) Marshal.ReleaseComObject(r); }
                }
            }
            catch (Exception) { }
            finally { if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy); }
            return list;
        }

        public static bool IsBlocked(string path) =>
            !string.IsNullOrEmpty(path) && List().Any(r => string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase));

        /// <summary>Adds an outbound block rule for <paramref name="path"/>. Needs Administrator. Returns null or an error text.</summary>
        public static string Block(string path)
        {
            if (string.IsNullOrEmpty(path) || !System.IO.Path.IsPathRooted(path)) return "No program file to block.";
            object policy = null, rule = null;
            try
            {
                policy = Policy();
                var rt = Type.GetTypeFromProgID("HNetCfg.FWRule");
                rule = Activator.CreateInstance(rt);
                dynamic r = rule;
                r.Name = RuleName(path);
                r.Description = "Created by HVNC Monitor when you clicked Block network. Blocks all outgoing connections of " + path +
                                ". Remove it in HVNC Monitor (Settings > Blocked programs) or in Windows Defender Firewall.";
                r.ApplicationName = path;
                r.Grouping = Group;
                r.Direction = DirOut;
                r.Action = ActionBlock;
                r.Profiles = AllProfiles;
                r.Enabled = true;
                dynamic p = policy;
                p.Rules.Remove(RuleName(path));   // never two rules for one program
                p.Rules.Add(r);
                return null;
            }
            catch (UnauthorizedAccessException) { return "Blocking needs Administrator rights: use \"Restart as Administrator\" first."; }
            catch (COMException ex) when ((uint)ex.HResult == 0x80070005) { return "Blocking needs Administrator rights: use \"Restart as Administrator\" first."; }
            catch (Exception ex) { return "Windows Firewall refused the rule: " + ex.Message; }
            finally
            {
                if (rule != null && Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
            }
        }

        /// <summary>Removes one of this monitor's rules (by name; rules of other programs are never touched). Returns null or an error text.</summary>
        public static string Remove(string ruleName)
        {
            if (!List().Any(r => r.Name == ruleName)) return null;   // already gone, or not ours
            object policy = null;
            try
            {
                policy = Policy();
                dynamic p = policy;
                p.Rules.Remove(ruleName);
                return null;
            }
            catch (UnauthorizedAccessException) { return "Removing the rule needs Administrator rights: use \"Restart as Administrator\" first."; }
            catch (COMException ex) when ((uint)ex.HResult == 0x80070005) { return "Removing the rule needs Administrator rights: use \"Restart as Administrator\" first."; }
            catch (Exception ex) { return "Windows Firewall refused: " + ex.Message; }
            finally { if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy); }
        }

        /// <summary>Removes the rule for a program path, if this monitor created one.</summary>
        public static string Unblock(string path)
        {
            var r = List().FirstOrDefault(x => string.Equals(x.Path, path, StringComparison.OrdinalIgnoreCase));
            return r == null ? null : Remove(r.Name);
        }
    }
}
