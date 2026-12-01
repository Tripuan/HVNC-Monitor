using System;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

namespace AntiHvnc
{
    /// <summary>
    /// One monitor per user session. The running copy holds a named mutex and listens on a named event; a second start
    /// sets the event (the running copy shows its window) and exits.
    ///
    /// The running copy is often elevated (Start with Windows runs it as Administrator) while a double-click starts a
    /// normal copy. The default access list of an elevated process's objects only allows Administrators and SYSTEM,
    /// so both objects get an explicit one that also allows the current user. (No integrity label is needed: Windows
    /// labels objects made by Medium-or-higher processes as Medium, and setting a label needs a privilege.)
    /// </summary>
    internal sealed class SingleInstance : IDisposable
    {
        public const string MutexName = @"Local\HVNC-Monitor-UI";
        public const string ShowEventName = @"Local\HVNC-Monitor-Show";

        private Mutex _mutex;
        private bool _owned;
        private readonly string _name;

        public SingleInstance() : this(MutexName) { }

        /// <summary>Tests use their own name so they never collide with a running monitor.</summary>
        internal SingleInstance(string name) { _name = name; }

        /// <summary>SDDL: full access for SYSTEM, Administrators and the current user.</summary>
        internal static string Sddl()
        {
            string user;
            using (var id = WindowsIdentity.GetCurrent()) user = id.User.Value;
            return "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + user + ")";
        }

        /// <summary>Tries to become the running copy, waiting up to <paramref name="wait"/> for a closing one.
        /// False = another copy is running (including one this process may not even open).</summary>
        public bool TryAcquire(TimeSpan wait)
        {
            if (_owned) return true;
            try
            {
                if (_mutex == null)
                {
                    var sec = new MutexSecurity();
                    sec.SetSecurityDescriptorSddlForm(Sddl());
                    _mutex = new Mutex(false, _name, out _, sec);
                }
                try { _owned = _mutex.WaitOne(wait); }
                catch (AbandonedMutexException) { _owned = true; }   // previous copy crashed: take over
                return _owned;
            }
            catch (UnauthorizedAccessException) { return false; }    // exists, made by a copy we may not open
            catch (WaitHandleCannotBeOpenedException) { return false; }
        }

        /// <summary>Lets another copy start (before "Restart as Administrator").</summary>
        public void Release()
        {
            if (_owned) { try { _mutex.ReleaseMutex(); } catch (ApplicationException) { } _owned = false; }
        }

        /// <summary>Event the running copy waits on; null if it cannot be created.</summary>
        public static EventWaitHandle CreateShowEvent()
        {
            try
            {
                var sec = new EventWaitHandleSecurity();
                sec.SetSecurityDescriptorSddlForm(Sddl());
                return new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName, out _, sec);
            }
            catch (Exception) { return null; }
        }

        /// <summary>Asks the running copy to show its window. False if it could not be reached.</summary>
        public static bool SignalRunningCopy()
        {
            try
            {
                using (var ev = EventWaitHandle.OpenExisting(ShowEventName, EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize))
                    return ev.Set();
            }
            catch (Exception) { return false; }
        }

        public void Dispose()
        {
            Release();
            _mutex?.Dispose();
            _mutex = null;
        }
    }
}
