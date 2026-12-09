using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.DirectoryServices.ActiveDirectory;
using System.DirectoryServices.Protocols;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;

namespace AdreconCommandExecUnit
{
    internal static class SessionRecon
    {
        private const int WTS_USERNAME = 5;
        private const int WTS_DOMAIN_NAME = 7;
        private const int WTS_CLIENT_NAME = 10;
        private const int WTS_CLIENT_PROTOCOL_TYPE = 16;
        private const int WTS_TYPE_SESSION_INFO_LEVEL_1 = 2;
        private const int NERR_SUCCESS = 0;
        private const int ERROR_MORE_DATA = 234;
        private const int MAX_PREFERRED_LENGTH = -1;
        private const int ERROR_IO_PENDING = 997;
        private static readonly int[] PendingRetryDelaysMs = { 250, 500, 1000 };

        private enum WtsConnectState
        {
            Active, Connected, ConnectQuery, Shadow, Disconnected, Idle,
            Listen, Reset, Down, Init
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO
        {
            public int SessionId;
            public IntPtr WinStationName;
            public WtsConnectState State;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO_1
        {
            public int ExecEnvId;
            public WtsConnectState State;
            public int SessionId;
            public IntPtr SessionName;
            public IntPtr HostName;
            public IntPtr UserName;
            public IntPtr DomainName;
            public IntPtr FarmName;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SESSION_INFO_10
        {
            public IntPtr ClientName;
            public IntPtr UserName;
            public uint ActiveSeconds;
            public uint IdleSeconds;
        }

        [DllImport("Wtsapi32.dll", EntryPoint = "WTSOpenServerW",
            CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr WTSOpenServer(string serverName);

        [DllImport("Wtsapi32.dll")]
        private static extern void WTSCloseServer(IntPtr serverHandle);

        [DllImport("Wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW",
            CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WTSEnumerateSessions(IntPtr serverHandle, int reserved,
            int version, out IntPtr sessionInfo, out int count);

        [DllImport("Wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsExW",
            CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WTSEnumerateSessionsEx(IntPtr serverHandle, ref int level,
            int filter, out IntPtr sessionInfo, out int count);

        [DllImport("Wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW",
            CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WTSQuerySessionInformation(IntPtr serverHandle,
            int sessionId, int informationClass, out IntPtr buffer, out int bytesReturned);

        [DllImport("Wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);

        [DllImport("Wtsapi32.dll", EntryPoint = "WTSFreeMemoryExW",
            CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WTSFreeMemoryEx(int typeClass, IntPtr memory,
            int numberOfEntries);

        [DllImport("Netapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int NetSessionEnum(string serverName, string clientName,
            string userName, int level, out IntPtr buffer, int preferredMaximumLength,
            out int entriesRead, out int totalEntries, ref int resumeHandle);

        [DllImport("Netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);

        internal static List<LdapRecon.ReconFile> Run(ReconConfig config)
        {
            var requestedUsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string user in config.Users) requestedUsers.Add(NormalizeUser(user));
            var resolvedGroupUsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool explicitHosts = config.Hosts.Length > 0;
            var hosts = new List<string>();
            if (explicitHosts) hosts.AddRange(config.Hosts);
            var lastSeen = new Dictionary<string, DateTime?>(StringComparer.OrdinalIgnoreCase);

            // Default scope is every domain host. Restrict to config.Hosts only when the
            // operator supplies an explicit list. An AD connection is needed whenever we
            // must discover hosts (no explicit list) or resolve group membership.
            if (!explicitHosts || config.Groups.Length > 0)
            {
                DirectoryEndpoint endpoint = ResolveEndpoint(config);
                using (LdapConnection connection = OpenConnection(endpoint, config))
                {
                    LdapRecon.Pace(config);
                    connection.Bind();
                    string baseDn = ResolveBaseDn(connection, config.BaseDn, config);
                    if (!explicitHosts)
                    {
                        foreach (HostInfo info in DiscoverHosts(connection, baseDn, config))
                        {
                            hosts.Add(info.HostName);
                            lastSeen[info.HostName] = info.LastLogonUtc;
                        }
                    }
                    foreach (string group in config.Groups)
                    {
                        string groupDn = FindGroupDn(connection, baseDn, group, config);
                        if (groupDn == null) continue;
                        foreach (string member in ResolveNestedGroupUsers(connection, baseDn, groupDn,
                            config.PageSize, config))
                            resolvedGroupUsers.Add(member);
                    }
                }
            }
            var observations = new List<object>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var probes = new List<object>();
            for (int index = 0; index < hosts.Count; index++)
            {
                string host = hosts[index];
                Probe probe = ProbeHost(host);
                foreach (SessionEntry entry in probe.Wts)
                {
                    string normalized = NormalizeUser(entry.UserName);
                    if (!MatchesFilter(normalized, requestedUsers, resolvedGroupUsers,
                        config.Groups.Length > 0)) continue;
                    string evidence = InteractiveEvidence(entry);
                    string key = host + "|" + normalized + "|" + evidence;
                    if (!seen.Add(key)) continue;
                    var observation = new Dictionary<string, object>
                    {
                        { "host", host },
                        { "user", DisplayUser(entry.LogonDomain, entry.UserName) },
                        { "evidence", evidence },
                        { "state", entry.ConnectionState }
                    };
                    if (!string.IsNullOrWhiteSpace(entry.ClientName))
                        observation["client"] = entry.ClientName;
                    observations.Add(observation);
                }
                foreach (SmbSessionEntry entry in probe.Smb)
                {
                    string normalized = NormalizeUser(entry.UserName);
                    if (!IsUserAccount(normalized)
                        || !MatchesFilter(normalized, requestedUsers, resolvedGroupUsers,
                            config.Groups.Length > 0)) continue;
                    string client = NormalizeClient(entry.ClientName);
                    string key = host + "|" + normalized + "|observed-smb-session|" + client;
                    if (!seen.Add(key)) continue;
                    var observation = new Dictionary<string, object>
                    {
                        { "host", host },
                        { "user", entry.UserName },
                        { "evidence", "observed-smb-session" }
                    };
                    if (!string.IsNullOrEmpty(client)) observation["client"] = client;
                    observations.Add(observation);
                }
                var probeRecord = new Dictionary<string, object>
                {
                    { "host", host },
                    { "wts", probe.WtsStatus },
                    { "smb", probe.SmbStatus }
                };
                if (!string.IsNullOrEmpty(probe.WtsDetail)) probeRecord["wtsDetail"] = probe.WtsDetail;
                if (!string.IsNullOrEmpty(probe.SmbDetail)) probeRecord["smbDetail"] = probe.SmbDetail;
                if (probe.WtsErrorCode != null) probeRecord["wtsErrorCode"] = probe.WtsErrorCode.Value;
                DateTime? lastSeenUtc;
                if (lastSeen.TryGetValue(host, out lastSeenUtc) && lastSeenUtc != null)
                    probeRecord["lastLogonUtc"] = lastSeenUtc.Value.ToString("o");
                probes.Add(probeRecord);
                if (config.DelayMs > 0 && index + 1 < hosts.Count)
                    Thread.Sleep(config.DelayMs);
            }
            var notes = BuildProbeNotes(probes, observations);
            // Emit a single active-sessions file (ID 30). The per-host probe notes -
            // why a host was denied/unreachable/empty - are preserved under meta so
            // the "no result" signal is not lost without a second output file.
            var output = new Dictionary<string, object>
            {
                { "sessions", observations },
                { "meta", new Dictionary<string, object>
                    {
                        { "hostsScanned", hosts.Count },
                        { "notes", notes },
                        { "probes", probes }
                    } }
            };
            return new List<LdapRecon.ReconFile>
            {
                new LdapRecon.ReconFile { Id = 30, Json = JsonWriter.Serialize(output) }
            };
        }

        private sealed class SessionEntry
        {
            internal string UserName;
            internal string LogonDomain;
            internal int SessionId;
            internal string ConnectionState;
            internal string SessionType;
            internal string ClientName;
        }

        private sealed class SmbSessionEntry
        {
            internal string ClientName;
            internal string UserName;
        }

        private sealed class Probe
        {
            internal List<SessionEntry> Wts = new List<SessionEntry>();
            internal string WtsStatus = "unknown";
            internal string WtsDetail;
            internal List<SmbSessionEntry> Smb = new List<SmbSessionEntry>();
            internal string SmbStatus = "unknown";
            internal string SmbDetail;
            internal int? WtsErrorCode;
        }

        private sealed class HostInfo
        {
            internal string HostName;
            internal DateTime? LastLogonUtc;
        }

        private static List<string> ServerCandidates(string host)
        {
            var output = new List<string>();
            string trimmed = (host ?? string.Empty).Trim().TrimStart('\\');
            if (!string.IsNullOrEmpty(trimmed)) output.Add(trimmed);
            string netbios = ToWtsServerName(host);
            if (!string.IsNullOrEmpty(netbios) && !output.Contains(netbios)) output.Add(netbios);
            return output;
        }

        /// <summary>
        /// Probes one host over both WTS and SMB. Each channel tries the FQDN and then the
        /// NetBIOS name, so a DNS-only / cross-segment network no longer returns a silent
        /// empty result. The per-channel status (ok/empty/denied/unreachable/error) and the
        /// error text are surfaced so "no sessions" is never ambiguous.
        /// </summary>
        private static Probe ProbeHost(string host)
        {
            var probe = new Probe();
            List<string> candidates = ServerCandidates(host);

            bool wtsResolved = false;
            foreach (string candidate in candidates)
            {
                try
                {
                    List<SessionEntry> entries = EnumerateWts(candidate);
                    probe.Wts = entries;
                    probe.WtsStatus = entries.Count > 0 ? "ok" : "empty";
                    probe.WtsDetail = "enumerated via " + candidate;
                    wtsResolved = true;
                    break;
                }
                catch (Exception error)
                {
                    probe.WtsErrorCode = Win32Code(error);
                    probe.WtsStatus = ClassifyProbe(probe.WtsErrorCode);
                    probe.WtsDetail = DescribeProbe(probe.WtsErrorCode) + " (tried " + candidate + ")";
                }
            }
            if (!wtsResolved && probe.WtsStatus == "unknown") probe.WtsStatus = "error";

            bool smbResolved = false;
            foreach (string candidate in candidates)
            {
                try
                {
                    List<SmbSessionEntry> entries = EnumerateSmb(candidate);
                    probe.Smb = entries;
                    probe.SmbStatus = entries.Count > 0 ? "ok" : "empty";
                    probe.SmbDetail = "enumerated via " + candidate;
                    smbResolved = true;
                    break;
                }
                catch (Exception error)
                {
                    probe.SmbStatus = ClassifyProbe(Win32Code(error));
                    probe.SmbDetail = DescribeProbe(Win32Code(error)) + " (tried " + candidate + ")";
                }
            }
            if (!smbResolved && probe.SmbStatus == "unknown") probe.SmbStatus = "error";
            return probe;
        }

        private static int? Win32Code(Exception error)
        {
            if (error == null) return null;
            var win32 = error as Win32Exception;
            if (win32 != null && win32.NativeErrorCode != 0) return win32.NativeErrorCode;
            Exception inner = error.InnerException;
            if (inner != null && inner != error) return Win32Code(inner);
            return null;
        }

        private static string ClassifyProbe(int? code)
        {
            if (code == null) return "error";
            int value = code.Value;
            if (value == 5 || value == 1210 || value == 1247) return "denied";
            if (value == 2 || value == 53 || value == 67 || value == 1225 || value == 10060 || value == 11001)
                return "unreachable";
            return "error";
        }

        private static string DescribeProbe(int? code)
        {
            int value = code ?? -1;
            if (value == 5 || value == 1210 || value == 1247)
                return "access denied (bind account likely lacks SeRemoteInteractivePrivilege / local-admin on target)";
            if (value == 1225 || value == 10060 || value == 11001)
                return "remote not listening / timed out (verify the network path to this host)";
            if (value == 2 || value == 53 || value == 67)
                return "name not found (verify DNS/FQDN resolution for this host)";
            if (value > 0) return "error code " + value;
            return "unknown error";
        }

        private static List<object> BuildProbeNotes(List<object> probes, List<object> observations)
        {
            var notes = new List<object>();
            int denied = 0, unreachable = 0, empty = 0, ok = 0;
            foreach (object value in probes)
            {
                var probe = value as Dictionary<string, object>;
                if (probe == null) continue;
                foreach (string channel in new[] { "wts", "smb" })
                {
                    string status = Convert.ToString(probe[channel]);
                    if (status == "denied") denied++;
                    else if (status == "unreachable") unreachable++;
                    else if (status == "empty") empty++;
                    else if (status == "ok") ok++;
                }
            }
            if (observations.Count == 0)
                notes.Add("No live sessions matched the current user/group filter. The per-host 'probes' array explains each host: 'denied' = missing permission, 'unreachable' = name/network failure, 'empty' = host reported zero sessions.");
            if (denied > 0)
                notes.Add(denied + " host probe(s) were access-denied. Remote WTS/SMB enumeration requires SeRemoteInteractivePrivilege (Remote Service Logon) or local-admin on the target - grant it via a user-rights GPO, or run the recon with an account that has it.");
            if (unreachable > 0)
                notes.Add(unreachable + " host probe(s) were unreachable (name not found / not listening). Verify the FQDN, DNS and network path to those hosts.");
            if (empty > 0 && ok == 0 && denied == 0 && unreachable == 0)
                notes.Add(empty + " host probe(s) reported zero sessions. If admins are logged in but not shown, re-check the SeRemoteInteractivePrivilege requirement and that the target WTS service is enabled.");
            return notes;
        }

        private static bool MatchesFilter(string user,
            HashSet<string> requestedUsers, HashSet<string> resolvedGroupUsers,
            bool groupFilterApplied)
        {
            if (requestedUsers.Count == 0 && !groupFilterApplied) return true;
            return requestedUsers.Contains(user) || resolvedGroupUsers.Contains(user);
        }

        private static string InteractiveEvidence(SessionEntry entry)
        {
            if (string.Equals(entry.ConnectionState, "disconnected",
                StringComparison.OrdinalIgnoreCase))
                return "disconnected-interactive";
            if (string.Equals(entry.SessionType, "rdp", StringComparison.OrdinalIgnoreCase))
                return "confirmed-rdp";
            if (string.Equals(entry.SessionType, "console", StringComparison.OrdinalIgnoreCase))
                return "confirmed-console";
            return "confirmed-interactive";
        }

        private static string DisplayUser(string domain, string user)
        {
            return string.IsNullOrWhiteSpace(domain) ? user : domain + "\\" + user;
        }

        private static bool IsUserAccount(string user)
        {
            return !string.IsNullOrWhiteSpace(user)
                && !user.EndsWith("$", StringComparison.Ordinal)
                && !string.Equals(user, "ANONYMOUS LOGON", StringComparison.OrdinalIgnoreCase);
        }

        private static string NormalizeClient(string client)
        {
            return string.IsNullOrWhiteSpace(client)
                ? null : client.Trim().TrimStart('\\');
        }

        private static List<SmbSessionEntry> EnumerateSmb(string server)
        {
            var output = new List<SmbSessionEntry>();
            string serverName = "\\\\" + server;
            int resume = 0;
            int status;
            do
            {
                IntPtr buffer = IntPtr.Zero;
                int entriesRead;
                int totalEntries;
                try
                {
                    status = NetSessionEnum(serverName, null, null, 10, out buffer,
                        MAX_PREFERRED_LENGTH, out entriesRead, out totalEntries, ref resume);
                    if (status != NERR_SUCCESS && status != ERROR_MORE_DATA)
                        ThrowWindowsError(status, "NetSessionEnum failed for " + serverName);
                    int size = Marshal.SizeOf(typeof(SESSION_INFO_10));
                    IntPtr current = buffer;
                    for (int index = 0; index < entriesRead; index++)
                    {
                        var info = (SESSION_INFO_10)Marshal.PtrToStructure(
                            current, typeof(SESSION_INFO_10));
                        output.Add(new SmbSessionEntry
                        {
                            ClientName = PointerString(info.ClientName),
                            UserName = PointerString(info.UserName)
                        });
                        current = IntPtr.Add(current, size);
                    }
                }
                finally
                {
                    if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
                }
            }
            while (status == ERROR_MORE_DATA);
            return output;
        }

        private static List<SessionEntry> EnumerateWts(string hostName)
        {
            var output = new List<SessionEntry>();
            string serverName = hostName;
            IntPtr server = WTSOpenServer(serverName);
            if (server == IntPtr.Zero)
                ThrowWindowsError("WTSOpenServer failed for " + serverName);
            IntPtr buffer = IntPtr.Zero;
            int count = 0;
            bool extended = false;
            try
            {
                int extendedError;
                try
                {
                    extended = TryEnumerateSessionsExWithPendingRetry(server, out buffer,
                        out count, out extendedError);
                }
                catch (EntryPointNotFoundException)
                {
                    // Windows Server 2008 lacks the extended API; use the legacy call.
                    extendedError = 127;
                }
                if (!extended)
                {
                    try
                    {
                        EnumerateSessionsWithPendingRetry(server, serverName,
                            out buffer, out count);
                    }
                    catch (Win32Exception legacyError)
                    {
                        throw new Win32Exception(legacyError.NativeErrorCode,
                            "WTSEnumerateSessionsExW failed for " + serverName + " ("
                            + extendedError + "): " + new Win32Exception(extendedError).Message
                            + "; " + legacyError.Message);
                    }
                }
                int size = Marshal.SizeOf(extended
                    ? typeof(WTS_SESSION_INFO_1) : typeof(WTS_SESSION_INFO));
                IntPtr current = buffer;
                for (int index = 0; index < count; index++)
                {
                    int sessionId;
                    WtsConnectState state;
                    string user;
                    string domain;
                    if (extended)
                    {
                        var info = (WTS_SESSION_INFO_1)Marshal.PtrToStructure(
                            current, typeof(WTS_SESSION_INFO_1));
                        sessionId = info.SessionId;
                        state = info.State;
                        user = PointerString(info.UserName);
                        domain = PointerString(info.DomainName);
                    }
                    else
                    {
                        var info = (WTS_SESSION_INFO)Marshal.PtrToStructure(
                            current, typeof(WTS_SESSION_INFO));
                        sessionId = info.SessionId;
                        state = info.State;
                        user = QueryString(server, sessionId, WTS_USERNAME, true);
                        domain = QueryString(server, sessionId, WTS_DOMAIN_NAME, false);
                    }
                    if (!string.IsNullOrWhiteSpace(user))
                    {
                        int protocol = QueryUInt16(server, sessionId,
                            WTS_CLIENT_PROTOCOL_TYPE);
                        output.Add(new SessionEntry
                        {
                            UserName = user,
                            LogonDomain = domain,
                            SessionId = sessionId,
                            ConnectionState = StateName(state),
                            SessionType = protocol == 2 ? "rdp" : protocol == 0
                                ? "console" : "terminal-services",
                            ClientName = QueryString(server, sessionId,
                                WTS_CLIENT_NAME, false)
                        });
                    }
                    current = IntPtr.Add(current, size);
                }
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    if (extended)
                        WTSFreeMemoryEx(WTS_TYPE_SESSION_INFO_LEVEL_1, buffer, count);
                    else
                        WTSFreeMemory(buffer);
                }
                WTSCloseServer(server);
            }
            return output;
        }

        private static bool TryEnumerateSessionsExWithPendingRetry(IntPtr server,
            out IntPtr buffer, out int count, out int errorCode)
        {
            buffer = IntPtr.Zero;
            count = 0;
            errorCode = 0;
            for (int attempt = 0; ; attempt++)
            {
                int level = 1;
                if (WTSEnumerateSessionsEx(server, ref level, 0, out buffer, out count))
                    return true;

                errorCode = Marshal.GetLastWin32Error();
                if (buffer != IntPtr.Zero)
                {
                    WTSFreeMemoryEx(WTS_TYPE_SESSION_INFO_LEVEL_1, buffer, count);
                    buffer = IntPtr.Zero;
                }
                count = 0;
                if (errorCode != ERROR_IO_PENDING
                    || attempt >= PendingRetryDelaysMs.Length)
                    return false;
                Thread.Sleep(PendingRetryDelaysMs[attempt]);
            }
        }

        private static void EnumerateSessionsWithPendingRetry(IntPtr server,
            string serverName, out IntPtr buffer, out int count)
        {
            buffer = IntPtr.Zero;
            count = 0;
            for (int attempt = 0; ; attempt++)
            {
                if (WTSEnumerateSessions(server, 0, 1, out buffer, out count)) return;

                int code = Marshal.GetLastWin32Error();
                if (buffer != IntPtr.Zero)
                {
                    WTSFreeMemory(buffer);
                    buffer = IntPtr.Zero;
                }
                count = 0;
                if (code != ERROR_IO_PENDING || attempt >= PendingRetryDelaysMs.Length)
                {
                    string suffix = code == ERROR_IO_PENDING
                        ? " after " + (attempt + 1) + " attempts"
                        : string.Empty;
                    ThrowWindowsError(code, "WTSEnumerateSessions failed for "
                        + serverName + suffix);
                }
                Thread.Sleep(PendingRetryDelaysMs[attempt]);
            }
        }

        private static string ToWtsServerName(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return host;
            string value = host.Trim().TrimStart('\\');
            int dot = value.IndexOf('.');
            if (dot > 0) value = value.Substring(0, dot);
            return value;
        }

        private static string PointerString(IntPtr value)
        {
            return value == IntPtr.Zero ? null : Marshal.PtrToStringUni(value);
        }

        private static string QueryString(IntPtr server, int sessionId,
            int informationClass, bool required)
        {
            IntPtr buffer = IntPtr.Zero;
            int bytes;
            try
            {
                if (!WTSQuerySessionInformation(server, sessionId, informationClass,
                    out buffer, out bytes))
                {
                    if (required)
                        ThrowWindowsError("WTSQuerySessionInformation failed for session "
                            + sessionId);
                    return null;
                }
                return buffer == IntPtr.Zero || bytes <= 1
                    ? null : Marshal.PtrToStringUni(buffer);
            }
            finally
            {
                if (buffer != IntPtr.Zero) WTSFreeMemory(buffer);
            }
        }

        private static int QueryUInt16(IntPtr server, int sessionId, int informationClass)
        {
            IntPtr buffer = IntPtr.Zero;
            int bytes;
            try
            {
                if (!WTSQuerySessionInformation(server, sessionId, informationClass,
                    out buffer, out bytes) || buffer == IntPtr.Zero || bytes < 2)
                    return -1;
                return (ushort)Marshal.ReadInt16(buffer);
            }
            finally
            {
                if (buffer != IntPtr.Zero) WTSFreeMemory(buffer);
            }
        }

        private static string StateName(WtsConnectState state)
        {
            if (state == WtsConnectState.Active) return "active";
            if (state == WtsConnectState.Disconnected) return "disconnected";
            if (state == WtsConnectState.Connected) return "connected";
            if (state == WtsConnectState.Idle) return "idle";
            return state.ToString().ToLowerInvariant();
        }

        private static void ThrowWindowsError(string operation)
        {
            ThrowWindowsError(Marshal.GetLastWin32Error(), operation);
        }

        private static void ThrowWindowsError(int code, string operation)
        {
            var native = new Win32Exception(code);
            throw new Win32Exception(code, operation + " (" + code + "): " + native.Message);
        }

        private sealed class DirectoryEndpoint
        {
            internal string Host;
            internal int Port;
            internal bool Tls;
        }

        private static DirectoryEndpoint ResolveEndpoint(ReconConfig config)
        {
            if (!string.IsNullOrEmpty(config.Server)) return ParseServer(config.Server);
            try
            {
                if (string.IsNullOrEmpty(config.Domain))
                {
                    using (Domain domain = Domain.GetComputerDomain())
                    using (DomainController controller = domain.FindDomainController())
                        return new DirectoryEndpoint { Host = controller.Name };
                }
                DirectoryContext context = string.IsNullOrEmpty(config.BindUser)
                    ? new DirectoryContext(DirectoryContextType.Domain, config.Domain)
                    : new DirectoryContext(DirectoryContextType.Domain, config.Domain,
                        config.BindUser, config.BindPassword ?? string.Empty);
                using (Domain domain = Domain.GetDomain(context))
                using (DomainController controller = domain.FindDomainController())
                    return new DirectoryEndpoint { Host = controller.Name };
            }
            catch (Exception error)
            {
                throw new InvalidOperationException(
                    "DC discovery failed while resolving session scope or group filters.", error);
            }
        }

        private static DirectoryEndpoint ParseServer(string server)
        {
            string value = server.Trim();
            bool tls = value.StartsWith("ldaps://", StringComparison.OrdinalIgnoreCase);
            if (tls) value = value.Substring(8);
            else if (value.StartsWith("ldap://", StringComparison.OrdinalIgnoreCase))
                value = value.Substring(7);
            int slash = value.IndexOf('/');
            if (slash >= 0) value = value.Substring(0, slash);
            int port = tls ? 636 : 389;
            int colon = value.LastIndexOf(':');
            if (colon > 0)
            {
                int parsed;
                if (!int.TryParse(value.Substring(colon + 1), out parsed))
                    throw new ArgumentException("server contains an invalid port.");
                port = parsed;
                value = value.Substring(0, colon);
            }
            return new DirectoryEndpoint { Host = value, Port = port, Tls = tls };
        }

        private static LdapConnection OpenConnection(DirectoryEndpoint endpoint, ReconConfig config)
        {
            int port = endpoint.Port > 0 ? endpoint.Port : (config.UseTls ? 636 : 389);
            var identifier = new LdapDirectoryIdentifier(endpoint.Host, port, false, false);
            LdapConnection connection = string.IsNullOrEmpty(config.BindUser)
                ? new LdapConnection(identifier)
                : new LdapConnection(identifier,
                    new NetworkCredential(config.BindUser, config.BindPassword ?? string.Empty));
            connection.AuthType = string.Equals(config.AuthMode, "kerberos", StringComparison.OrdinalIgnoreCase)
                ? AuthType.Kerberos
                : AuthType.Negotiate;
            connection.SessionOptions.SecureSocketLayer = config.UseTls || endpoint.Tls;
            connection.Timeout = TimeSpan.FromSeconds(30);
            connection.SessionOptions.SendTimeout = TimeSpan.FromSeconds(30);
            return connection;
        }

        private static string ResolveBaseDn(LdapConnection connection, string configured,
            ReconConfig config)
        {
            if (!string.IsNullOrEmpty(configured)) return configured;
            var request = new SearchRequest("", "(objectClass=*)", SearchScope.Base,
                new string[] { "defaultNamingContext" });
            LdapRecon.Pace(config);
            var response = (SearchResponse)connection.SendRequest(request);
            foreach (SearchResultEntry entry in response.Entries)
            {
                DirectoryAttribute value = entry.Attributes["defaultNamingContext"];
                if (value != null && value.Count > 0) return Convert.ToString(value[0]);
            }
            throw new InvalidOperationException("RootDSE did not return defaultNamingContext.");
        }

        private static List<HostInfo> DiscoverHosts(LdapConnection connection, string baseDn,
            ReconConfig config)
        {
            var output = new List<HostInfo>();
            var request = new SearchRequest(baseDn,
                "(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
                SearchScope.Subtree, new string[] { "dNSHostName", "sAMAccountName", "lastLogonTimestamp" });
            var page = new PageResultRequestControl(config.PageSize > 0 ? config.PageSize : 500);
            request.Controls.Add(page);
            do
            {
                LdapRecon.Pace(config);
                var response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    string host = AttributeText(entry, "dNSHostName");
                    if (string.IsNullOrEmpty(host))
                        host = (AttributeText(entry, "sAMAccountName") ?? string.Empty).TrimEnd('$');
                    if (string.IsNullOrEmpty(host)) continue;
                    var info = new HostInfo { HostName = host };
                    info.LastLogonUtc = FileTimeToUtc(AttributeLong(entry, "lastLogonTimestamp"));
                    output.Add(info);
                }
                page.Cookie = ResponseCookie(response);
            }
            while (page.Cookie != null && page.Cookie.Length > 0);
            return output;
        }

        private static long? AttributeLong(SearchResultEntry entry, string name)
        {
            DirectoryAttribute attribute = entry.Attributes[name];
            if (attribute == null || attribute.Count == 0) return null;
            object value = attribute[0];
            if (value is long) return (long)value;
            if (value is int) return (int)value;
            if (value is byte[])
            {
                byte[] bytes = (byte[])value;
                if (bytes.Length >= 8)
                {
                    long result = 0;
                    for (int i = 7; i >= 0; i--) result = (result << 8) | bytes[i];
                    return result;
                }
            }
            long parsed;
            if (long.TryParse(Convert.ToString(value), out parsed)) return parsed;
            return null;
        }

        private static DateTime? FileTimeToUtc(long? fileTime)
        {
            if (fileTime == null) return null;
            long value = fileTime.Value;
            if (value <= 0) return null;
            try { return new DateTime(value, DateTimeKind.Utc); }
            catch (Exception) { return null; }
        }

        private static string FindGroupDn(LdapConnection connection, string baseDn, string group,
            ReconConfig config)
        {
            string escaped = EscapeFilter(group);
            var request = new SearchRequest(baseDn,
                "(&(objectClass=group)(|(sAMAccountName=" + escaped + ")(name=" + escaped + ")))",
                SearchScope.Subtree, new string[] { "distinguishedName" });
            LdapRecon.Pace(config);
            var response = (SearchResponse)connection.SendRequest(request);
            foreach (SearchResultEntry entry in response.Entries)
                return entry.DistinguishedName;
            return null;
        }

        private static List<string> ResolveNestedGroupUsers(LdapConnection connection,
            string baseDn, string groupDn, int pageSize, ReconConfig config)
        {
            var output = new List<string>();
            string filter = "(&(objectCategory=person)(objectClass=user)"
                + "(memberOf:1.2.840.113556.1.4.1941:=" + EscapeFilter(groupDn) + "))";
            var request = new SearchRequest(baseDn, filter, SearchScope.Subtree,
                new string[] { "sAMAccountName" });
            var page = new PageResultRequestControl(pageSize > 0 ? pageSize : 500);
            request.Controls.Add(page);
            do
            {
                LdapRecon.Pace(config);
                var response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    string user = AttributeText(entry, "sAMAccountName");
                    if (!string.IsNullOrEmpty(user)) output.Add(NormalizeUser(user));
                }
                page.Cookie = ResponseCookie(response);
            }
            while (page.Cookie != null && page.Cookie.Length > 0);
            return output;
        }

        private static byte[] ResponseCookie(SearchResponse response)
        {
            foreach (DirectoryControl control in response.Controls)
            {
                var page = control as PageResultResponseControl;
                if (page != null) return page.Cookie;
            }
            return null;
        }

        private static string AttributeText(SearchResultEntry entry, string name)
        {
            DirectoryAttribute attribute = entry.Attributes[name];
            return attribute != null && attribute.Count > 0 ? Convert.ToString(attribute[0]) : null;
        }

        private static string EscapeFilter(string value)
        {
            return value.Replace("\\", "\\5c").Replace("*", "\\2a")
                .Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");
        }

        private static string NormalizeUser(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return string.Empty;
            string normalized = value.Trim();
            int slash = normalized.LastIndexOf('\\');
            if (slash >= 0) normalized = normalized.Substring(slash + 1);
            int at = normalized.IndexOf('@');
            if (at > 0) normalized = normalized.Substring(0, at);
            return normalized;
        }

    }
}
