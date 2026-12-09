using System;
using System.Collections.Generic;
using System.DirectoryServices.ActiveDirectory;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace AdreconCommandExecUnit
{
    /// <summary>
    /// In-process Active Directory reconnaissance that mirrors ldapdomaindump.py:
    /// the same LDAP filters, the same minimal attribute sets, and paged results.
    /// All work runs against the agent's current security context (Kerberos/NTLM)
    /// unless an explicit bind account is supplied.
    /// </summary>
    internal static class LdapRecon
    {
        // Filters verbatim from ldapdump.py.
        private const string USERS_FILTER = "(&(objectCategory=person)(objectClass=user))";
        private const string COMPUTERS_FILTER = "(&(objectClass=computer)(objectClass=user))";
        private const string GROUPS_FILTER = "(objectClass=group)";
        private const string DOMAIN_FILTER = "(objectClass=domainDNS)";
        private const string TRUSTS_FILTER = "(objectClass=trustedDomain)";
        private const string SERVICE_ACCOUNTS_FILTER =
            "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))";

        // Minimal attribute sets verbatim from ldapdump.py (MINIMAL_*ATTRIBUTES).
        private static readonly string[] MINIMAL_USERS =
        {
            "cn", "name", "sAMAccountName", "distinguishedName", "memberOf", "primaryGroupId", "whenCreated",
            "whenChanged", "lastLogonTimestamp", "userAccountControl", "pwdLastSet", "objectSid",
            "sIDHistory", "description", "servicePrincipalName", "adminCount", "accountExpires",
            "msDS-SupportedEncryptionTypes", "msDS-AllowedToDelegateTo", "msTS-AllowedToDelegateTo"
        };
        private static readonly string[] MINIMAL_COMPUTERS =
        {
            "cn", "name", "sAMAccountName", "distinguishedName", "dNSHostName", "operatingSystem",
            "operatingSystemServicePack", "operatingSystemVersion", "lastLogonTimestamp",
            "pwdLastSet", "userAccountControl", "whenCreated", "whenChanged", "objectSid",
            "sIDHistory", "description", "memberOf", "primaryGroupId", "ms-DS-CreatorSID",
            "servicePrincipalName", "adminCount", "msDS-SupportedEncryptionTypes",
            "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity"
        };
        private static readonly string[] MINIMAL_GROUPS =
        {
            "cn", "name", "sAMAccountName", "member", "memberOf", "description", "whenCreated",
            "whenChanged", "objectSid", "sIDHistory", "distinguishedName", "managedBy",
            "adminCount", "groupType"
        };
        private static readonly string[] MINIMAL_SERVICE_ACCOUNTS =
        {
            "name", "sAMAccountName", "distinguishedName", "description", "memberOf",
            "servicePrincipalName", "pwdLastSet", "userAccountControl", "objectSid",
            "sIDHistory", "adminCount", "msDS-SupportedEncryptionTypes",
            "msDS-AllowedToDelegateTo", "msTS-AllowedToDelegateTo"
        };

        // Benign, commonly-present attributes used as per-run request noise so the
        // attribute set is never byte-identical to known ldapdump/BloodHound vectors.
        private static readonly string[] NOISE_ATTRIBUTES =
        {
            "mail", "info", "telephoneNumber", "mobile", "title", "department",
            "physicalDeliveryOfficeName", "pager"
        };

        private static readonly string[] OUTPUT_FIELD_ORDER =
        {
            "samaccountname", "userprincipalname", "displayname", "name", "cn",
            "distinguishedname", "dnshostname", "description", "mail", "objectsid",
            "objectguid", "objectclass", "objectcategory", "useraccountcontrol",
            "disabled", "samaccounttype", "admincount", "primarygroupid", "grouptype", "memberof",
            "member", "managedby", "serviceprincipalname", "proxyaddresses",
            "msds-supportedencryptiontypes", "pwdlastset", "accountexpires",
            "lastlogontimestamp", "lastlogon", "lastlogoff", "badpasswordtime",
            "lockouttime", "logonagedays", "passwordagedays", "dormant",
            "stalemachinepassword", "delegationtype", "delegationprotocol",
            "delegationservices", "sidhistory", "ms-ds-creatorsid",
            "whencreated", "whenchanged", "dscorepropagationdata"
        };

        private static readonly HashSet<string> FILE_TIME_ATTRIBUTES =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "accountexpires", "badpasswordtime", "lastlogon", "lastlogoff",
                "lastlogontimestamp", "lockouttime", "pwdlastset",
                "msds-userpasswordexpirytimecomputed"
            };

        private static readonly HashSet<string> GENERALIZED_TIME_ATTRIBUTES =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "whencreated", "whenchanged", "dscorepropagationdata",
                "msexchwhenmailboxcreated"
            };

        private sealed class Category
        {
            public string Key;
            public string Filter;
            public string[] Minimal;
            public SearchScope Scope;
        }

        private static List<Category> Categories(string target)
        {
            var all = new List<Category>
            {
                new Category { Key = "users", Filter = USERS_FILTER, Minimal = MINIMAL_USERS, Scope = SearchScope.Subtree },
                new Category { Key = "computers", Filter = COMPUTERS_FILTER, Minimal = MINIMAL_COMPUTERS, Scope = SearchScope.Subtree },
                new Category { Key = "groups", Filter = GROUPS_FILTER, Minimal = MINIMAL_GROUPS, Scope = SearchScope.Subtree },
                new Category { Key = "domain", Filter = DOMAIN_FILTER, Minimal = null, Scope = SearchScope.Base },
                new Category { Key = "trusts", Filter = TRUSTS_FILTER, Minimal = null, Scope = SearchScope.Subtree }
            };
            if (target == "serviceaccounts")
                return new List<Category>
                {
                    new Category { Key = "serviceaccounts", Filter = SERVICE_ACCOUNTS_FILTER,
                        Minimal = MINIMAL_SERVICE_ACCOUNTS, Scope = SearchScope.Subtree }
                };
            if (target == "all")
                return all;
            foreach (var category in all)
            {
                if (category.Key == target)
                    return new List<Category> { category };
            }
            throw new ArgumentException("Unknown target: " + target, "target");
        }

        /// <summary>
        /// Turns an exception into a diagnostic string. DirectoryOperationException
        /// and its kin carry a fixed Message ("An operation error occurred."); the
        /// actual server refusal is in the LDAP result code and diagnostic text.
        /// The LDAP details are placed FIRST and kept on one line because the host
        /// may truncate long result payloads from the end.
        /// </summary>
        public static string DescribeError(Exception ex)
        {
            StringBuilder detail = new StringBuilder();
            try
            {
                LdapException ldap = ex as LdapException;
                if (ldap != null)
                {
                    detail.Append("LDAP result code ").Append(ldap.ErrorCode);
                    // LdapException.ServerException / LdapResult are absent from some
                    // reference assemblies (e.g. Mono's build-time profile) but exist
                    // on the .NET Framework runtime the agent actually uses, so reach
                    // them through reflection to keep the build compiling everywhere.
                    System.Reflection.PropertyInfo serverProp = ldap.GetType().GetProperty("ServerException");
                    if (serverProp != null)
                    {
                        object server = serverProp.GetValue(ldap, null);
                        if (server != null)
                        {
                            object diag = GetPropertyValue(server, "DiagnosticMessage");
                            if (diag != null)
                                detail.Append(" [").Append(diag).Append(']');
                            object matched = GetPropertyValue(server, "MatchedDN");
                            if (matched != null)
                                detail.Append(" matchedDN=").Append(matched);
                        }
                    }
                    detail.Append("; ");
                }
            }
            catch (Exception)
            {
                // Diagnostics only; the exception text is still included below.
            }
            detail.Append(ex.GetType().Name).Append(": ").Append(ex.Message);
            return detail.ToString();
        }

        private static object GetPropertyValue(object instance, string name)
        {
            System.Reflection.PropertyInfo prop = instance.GetType().GetProperty(name);
            return prop != null ? prop.GetValue(instance, null) : null;
        }

        internal sealed class ReconFile
        {
            internal byte Id;
            internal string Json;
            internal byte[] Bytes; // set for binary payloads (zip); overrides Json on the wire
        }

        private sealed class SearchResultSet
        {
            internal readonly List<object> Items = new List<object>();
        }

        // One shared instance: jitter values only need to be unpredictable per request.
        private static readonly Random Jitter = new Random();

        /// <summary>
        /// Sleeps a random interval in [0, jitterMs] before the next LDAP request.
        /// With jitterMs = 0 the call is a no-op.
        /// </summary>
        internal static void Pace(ReconConfig config)
        {
            int delay  = config.DelayMs;
            int jitter = config.JitterMs;
            // Both components randomised independently — no fixed-baseline timing fingerprint.
            int sleep  = (delay  > 0 ? Jitter.Next(0, delay  + 1) : 0)
                       + (jitter > 0 ? Jitter.Next(0, jitter + 1) : 0);
            if (sleep > 0) Thread.Sleep(sleep);
        }

        /// <summary>
        /// Appends 1-3 benign, commonly-present attributes to a minimal request so the
        /// attribute vector never exactly matches known ldapdump/BloodHound queries.
        /// </summary>
        private static string[] AddAttributeNoise(string[] requested)
        {
            var taken = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string attribute in requested) taken.Add(attribute);
            var pool = new List<string>();
            foreach (string candidate in NOISE_ATTRIBUTES)
                if (!taken.Contains(candidate)) pool.Add(candidate);

            // Fisher-Yates shuffle of the candidate pool.
            for (int i = pool.Count - 1; i > 0; i--)
            {
                int j = Jitter.Next(i + 1);
                string t = pool[i];
                pool[i] = pool[j];
                pool[j] = t;
            }
            int count = Jitter.Next(2, 4); // 1..3
            if (count > pool.Count) count = pool.Count;
            if (count == 0) return requested;

            var result = new string[requested.Length + count];
            Array.Copy(requested, result, requested.Length);
            for (int i = 0; i < count; i++)
                result[requested.Length + i] = pool[i];
            return result;
        }

        /// <summary>
        /// Returns the categories in a randomized order so the per-run query sequence
        /// (users -> computers -> groups -> ...) is not a fixed fingerprint.
        /// </summary>
        private static List<Category> ShuffledCategories(List<Category> categories)
        {
            var shuffled = new List<Category>(categories);
            for (int i = shuffled.Count - 1; i > 0; i--)
            {
                int j = Jitter.Next(i + 1);
                var t = shuffled[i];
                shuffled[i] = shuffled[j];
                shuffled[j] = t;
            }
            return shuffled;
        }

        /// <summary>
        /// Round-robin endpoint pool: consecutive logical operations (category searches,
        /// policy reads, route queries) spread across the configured DCs, so no single
        /// controller receives the whole burst.
        /// </summary>
        private sealed class EndpointPool
        {
            internal readonly List<Endpoint> Endpoints;
            internal int Index;

            internal EndpointPool(List<Endpoint> endpoints)
            {
                Endpoints = endpoints;
            }

            internal Endpoint Next()
            {
                Endpoint endpoint = Endpoints[Index % Endpoints.Count];
                Index++;
                return endpoint;
            }
        }

        /// <summary>Opens a paced, bound connection to the next endpoint in the pool.</summary>
        private static LdapConnection OpenBound(EndpointPool pool, ReconConfig config)
        {
            Pace(config);
            Endpoint endpoint = pool.Next();
            var connection = OpenConnection(endpoint.Host, endpoint.Port,
                config.UseTls || endpoint.Tls, config.BindUser, config.BindPassword,
                config.AuthMode);
            connection.Bind();
            return connection;
        }

        /// <summary>Runs the configured recon and returns separately addressable JSON files.</summary>
        public static List<ReconFile> Run(ReconConfig config)
        {
            EndpointPool pool = new EndpointPool(ResolveEndpoints(config));
            string baseDn = ResolveBaseDnAcrossPool(pool, config);

            // Quick mode: targeted queries only, no full enumeration.
            if (config.Quick)
                return RunQuick(pool, baseDn, config);

            if (config.Operation == "inventory" && config.Target == "passwordpolicies")
            {
                using (LdapConnection connection = OpenBound(pool, config))
                    return new List<ReconFile>
                    {
                        File(25, BuildPasswordPolicies(connection, baseDn, config))
                    };
            }
            if (config.Operation == "inventory" && config.Target == "gpos")
            {
                using (LdapConnection connection = OpenBound(pool, config))
                    return new List<ReconFile>
                    {
                        File(26, BuildGpoAudit(connection, baseDn, config))
                    };
            }
            if (config.Operation == "inventory" && config.Target == "groups"
                && !string.IsNullOrEmpty(config.Group))
            {
                using (LdapConnection connection = OpenBound(pool, config))
                    return new List<ReconFile>
                    {
                        File(22, BuildGroupMembership(connection, baseDn, config))
                    };
            }
            if (config.Operation == "inventory" && config.Target == "users"
                && !string.IsNullOrEmpty(config.User))
            {
                using (LdapConnection connection = OpenBound(pool, config))
                    return new List<ReconFile>
                    {
                        File(20, BuildUserRecord(connection, baseDn, config))
                    };
            }

            var data = new Dictionary<string, List<object>>();
            var counts = new Dictionary<string, object>();
            var errors = new Dictionary<string, object>();
            Exception firstError = null;
            foreach (var category in ShuffledCategories(Categories(config.Target)))
            {
                try
                {
                    SearchResultSet result;
                    using (LdapConnection connection = OpenBound(pool, config))
                        result = SearchCategory(connection, baseDn, category, config);
                    data[category.Key] = result.Items;
                    counts[category.Key] = result.Items.Count;
                }
                catch (Exception ex)
                {
                    if (firstError == null)
                        firstError = ex;
                    data[category.Key] = null;
                    counts[category.Key] = 0;
                    errors[category.Key] = DescribeError(ex);
                }
            }
            if (errors.Count == counts.Count && firstError != null)
                throw firstError;

            if (config.Operation == "inventory")
            {
                var inventoryFiles = new List<ReconFile>();
                if (config.Target == "computers" && config.Minimal)
                    AddComputerDataFile(inventoryFiles, data, config);
                else if (config.Target == "serviceaccounts")
                    AddServiceAccountDataFile(inventoryFiles, data);
                else
                    AddDataFile(inventoryFiles, data, config.Target,
                        CategoryFileId(config.Target));
                return inventoryFiles;
            }

            return RunFull(data, pool, baseDn, config);
        }

        private static LdapConnection OpenConnection(string host, int port, bool useTls, string bindUser, string bindPassword, string authMode)
        {
            int effectivePort = port > 0 ? port : (useTls ? 636 : 389);
            var id = new LdapDirectoryIdentifier(host, effectivePort, false, false);

            LdapConnection connection;
            if (string.IsNullOrEmpty(bindUser))
            {
                // No explicit credential: bind with the current process security context
                // (Kerberos/NTLM) - the agent's Windows identity, no password on the wire.
                connection = new LdapConnection(id);
            }
            else
            {
                var credential = new NetworkCredential(bindUser, bindPassword ?? string.Empty);
                connection = new LdapConnection(id, credential);
            }

            // 'kerberos' forces a pure Kerberos bind, avoiding the NTLM-relay-shaped
            // SPNEGO negotiation exchange for accounts that can use Kerberos.
            bool kerberos = string.Equals(authMode, "kerberos", StringComparison.OrdinalIgnoreCase);
            connection.AuthType = kerberos ? AuthType.Kerberos : AuthType.Negotiate;
            connection.SessionOptions.SecureSocketLayer = useTls;
            // When not using TLS, enable SASL sealing (Kerberos session encryption) so
            // LDAP traffic is encrypted on the wire without requiring a DC certificate.
            // Sealing is a no-op when SecureSocketLayer is already true.
            if (!useTls)
            {
                connection.SessionOptions.Signing = true;
                connection.SessionOptions.Sealing = true;
            }
            connection.Timeout = TimeSpan.FromSeconds(30);
            connection.SessionOptions.SendTimeout = TimeSpan.FromSeconds(30);
            return connection;
        }

        private static SearchResultSet SearchCategory(LdapConnection connection, string baseDn, Category category, ReconConfig config)
        {
            var result = new SearchResultSet();
            string[] attributes = (config.Minimal && category.Minimal != null)
                ? AddAttributeNoise(category.Minimal) : null;

            var request = new SearchRequest(baseDn, category.Filter, category.Scope, attributes);
            int pageSize = config.PageSize > 0 ? config.PageSize : 500;
            var pageControl = new PageResultRequestControl(pageSize);
            if (category.Scope == SearchScope.Subtree)
                request.Controls.Add(pageControl);

            byte[] cookie = null;
            do
            {
                pageControl.Cookie = cookie;
                Pace(config);
                SearchResponse response = (SearchResponse)connection.SendRequest(request);
                if (response == null)
                    break;

                foreach (SearchResultEntry entry in response.Entries)
                {
                    result.Items.Add(EntryToObject(entry, category.Key, config));
                    if (config.MaxResults.HasValue && result.Items.Count >= config.MaxResults.Value)
                        break;
                }

                if (config.MaxResults.HasValue && result.Items.Count >= config.MaxResults.Value)
                {
                    break;
                }

                byte[] next = null;
                foreach (DirectoryControl control in response.Controls)
                {
                    PageResultResponseControl page = control as PageResultResponseControl;
                    if (page != null)
                    {
                        next = page.Cookie;
                        break;
                    }
                }
                cookie = category.Scope == SearchScope.Subtree ? next : null;
            }
            while (cookie != null && cookie.Length > 0);

            result.Items.Sort(CompareDirectoryEntries);

            return result;
        }

        private static int CompareDirectoryEntries(object left, object right)
        {
            var leftEntry = left as Dictionary<string, object>;
            var rightEntry = right as Dictionary<string, object>;
            string leftKey = GetText(leftEntry, "samaccountname")
                ?? GetText(leftEntry, "name") ?? GetText(leftEntry, "distinguishedname") ?? string.Empty;
            string rightKey = GetText(rightEntry, "samaccountname")
                ?? GetText(rightEntry, "name") ?? GetText(rightEntry, "distinguishedname") ?? string.Empty;
            return StringComparer.OrdinalIgnoreCase.Compare(leftKey, rightKey);
        }

        private static ReconFile File(byte id, object value)
        {
            return new ReconFile { Id = id, Json = JsonWriter.Serialize(value) };
        }

        private static ReconFile FileRaw(byte id, byte[] bytes)
        {
            return new ReconFile { Id = id, Bytes = bytes };
        }

        private static void AddDataFile(
            List<ReconFile> files, Dictionary<string, List<object>> data, string key, byte id)
        {
            List<object> value;
            if (data.TryGetValue(key, out value) && value != null)
                files.Add(File(id, value));
        }

        private static void AddComputerDataFile(List<ReconFile> files,
            Dictionary<string, List<object>> data, ReconConfig config)
        {
            List<object> values;
            if (!data.TryGetValue("computers", out values) || values == null) return;
            var output = new List<object>();
            foreach (object value in values)
            {
                var entry = value as Dictionary<string, object>;
                if (entry != null) output.Add(ComputerAuditRecord(entry));
            }
            files.Add(File(21, output));
        }

        private static void AddServiceAccountDataFile(List<ReconFile> files,
            Dictionary<string, List<object>> data)
        {
            List<object> values;
            if (!data.TryGetValue("serviceaccounts", out values) || values == null) return;
            var output = new List<object>();
            foreach (object value in values)
            {
                var entry = value as Dictionary<string, object>;
                if (entry != null) output.Add(ServiceAccountAuditRecord(entry));
            }
            files.Add(File(24, output));
        }

        private static Dictionary<string, object> ServiceAccountAuditRecord(
            Dictionary<string, object> entry)
        {
            long flags = 0;
            bool hasFlags = TryLong(entry, "useraccountcontrol", out flags);
            int passwordAge;
            bool hasPasswordAge = TryAgeDays(GetValue(entry, "pwdlastset"), out passwordAge);
            List<object> delegationServices = AsList(
                GetValue(entry, "msds-allowedtodelegateto"));
            bool unconstrained = (flags & 0x80000) != 0;
            bool protocolTransition = (flags & 0x1000000) != 0;
            var concerns = new List<object>();
            if ((flags & 0x2) != 0) concerns.Add("Disabled account retains SPNs");
            if ((flags & 0x10000) != 0) concerns.Add("Password never expires");
            if ((flags & 0x20) != 0) concerns.Add("Password not required");
            if ((flags & 0x400000) != 0) concerns.Add("Kerberos pre-authentication disabled");
            if ((flags & 0x200000) != 0) concerns.Add("DES-only Kerberos encryption");
            if (hasPasswordAge && passwordAge >= 180) concerns.Add("Password is at least 180 days old");
            if (unconstrained) concerns.Add("Unconstrained delegation");
            if (GetValue(entry, "admincount") != null) concerns.Add("Protected or privileged account");

            var output = new Dictionary<string, object>
            {
                { "account", GetText(entry, "samaccountname") },
                { "name", GetText(entry, "name") ?? GetText(entry, "cn") },
                { "spns", AsList(GetValue(entry, "serviceprincipalname")) },
                { "pwdlastset", GetValue(entry, "pwdlastset") },
                { "delegationtype", unconstrained ? "Unconstrained"
                    : delegationServices.Count > 0 ? "Constrained" : "None" },
                { "delegationprotocol", unconstrained || delegationServices.Count > 0
                    ? (protocolTransition ? "Kerberos with protocol transition" : "Kerberos only")
                    : "None" },
                { "delegationservices", delegationServices },
                { "memberof", GroupNames(AsList(GetValue(entry, "memberof"))) },
                { "concerns", concerns }
            };
            if (hasFlags) output["disabled"] = (flags & 0x2) != 0;
            if (hasPasswordAge) output["passwordagedays"] = passwordAge;
            return output;
        }

        private static List<object> GroupNames(List<object> distinguishedNames)
        {
            var output = new List<object>();
            foreach (object raw in distinguishedNames)
            {
                string value = Convert.ToString(raw);
                if (string.IsNullOrEmpty(value)) continue;
                output.Add(FirstDnValue(value));
            }
            return output;
        }

        private static Dictionary<string, object> ComputerAuditRecord(
            Dictionary<string, object> entry)
        {
            var output = new Dictionary<string, object>();
            object name = GetValue(entry, "name") ?? GetValue(entry, "cn");
            if (name != null) output["name"] = name;
            CopyField(output, entry, "dnshostname");
            CopyField(output, entry, "disabled");
            CopyField(output, entry, "operatingsystem");
            CopyField(output, entry, "operatingsystemversion");
            CopyField(output, entry, "lastlogontimestamp");
            CopyField(output, entry, "logonagedays");
            CopyField(output, entry, "dormant");
            CopyField(output, entry, "pwdlastset");
            CopyField(output, entry, "passwordagedays");
            CopyField(output, entry, "stalemachinepassword");
            CopyField(output, entry, "delegationtype");
            CopyField(output, entry, "delegationprotocol");
            CopyField(output, entry, "delegationservices");
            CopyField(output, entry, "samaccountname");
            CopyField(output, entry, "primarygroupid");
            CopyField(output, entry, "objectsid");
            CopyField(output, entry, "sidhistory");
            CopyField(output, entry, "description");
            CopyField(output, entry, "ms-ds-creatorsid");
            CopyField(output, entry, "useraccountcontrol");
            CopyField(output, entry, "whencreated");
            CopyField(output, entry, "whenchanged");
            CopyField(output, entry, "distinguishedname");
            return output;
        }

        private static void CopyField(Dictionary<string, object> output,
            Dictionary<string, object> input, string key)
        {
            object value = GetValue(input, key);
            if (value != null) output[key] = value;
        }

        /// <summary>
        /// Resolves one named group to its full, transitively-nested membership using
        /// the LDAP matchP rule (memberOf:1.2.840.113556.1.4.1941:=) - so members of
        /// member groups are included. Emits a single actionable record: the group plus
        /// who (and what) can get in.
        /// </summary>
        private static object BuildGroupMembership(LdapConnection connection,
            string baseDn, ReconConfig config)
        {
            string escaped = EscapeFilter(config.Group);
            var groupRequest = new SearchRequest(baseDn,
                "(&(objectClass=group)(|(sAMAccountName=" + escaped + ")(name=" + escaped + ")))",
                SearchScope.Subtree, new string[] { "name", "sAMAccountName",
                    "distinguishedName", "groupType", "description" });
            Pace(config);
            var groupResponse = (SearchResponse)connection.SendRequest(groupRequest);
            SearchResultEntry groupEntry = null;
            foreach (SearchResultEntry entry in groupResponse.Entries)
            {
                groupEntry = entry;
                break;
            }
            if (groupEntry == null)
                throw new InvalidOperationException("Group not found: " + config.Group);

            var group = new Dictionary<string, object>
            {
                { "name", AttributeString(groupEntry, "name")
                    ?? AttributeString(groupEntry, "sAMAccountName") ?? config.Group },
                { "samaccountname", AttributeString(groupEntry, "sAMAccountName") },
                { "distinguishedname", groupEntry.DistinguishedName },
                { "grouptype", AttributeString(groupEntry, "groupType") },
                { "description", AttributeString(groupEntry, "description") }
            };

            string memberFilter = "(&(objectClass=*)"
                + "(memberOf:1.2.840.113556.1.4.1941:=" + EscapeFilter(groupEntry.DistinguishedName) + "))";
            var memberRequest = new SearchRequest(baseDn, memberFilter, SearchScope.Subtree,
                new string[] { "name", "sAMAccountName", "distinguishedName", "objectClass" });
            var page = new PageResultRequestControl(500);
            memberRequest.Controls.Add(page);

            var members = new List<object>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            byte[] cookie = null;
            do
            {
                page.Cookie = cookie;
                Pace(config);
                var response = (SearchResponse)connection.SendRequest(memberRequest);
                if (response == null) break;
                foreach (SearchResultEntry entry in response.Entries)
                {
                    string dn = entry.DistinguishedName;
                    if (dn != null && !seen.Add(dn)) continue;
                    bool isUser = false, isGroup = false;
                    foreach (object raw in AttributeList(entry, "objectClass"))
                    {
                        string value = Convert.ToString(raw);
                        if (string.Equals(value, "user", StringComparison.OrdinalIgnoreCase)) isUser = true;
                        if (string.Equals(value, "group", StringComparison.OrdinalIgnoreCase)) isGroup = true;
                    }
                    string type = isUser ? "user" : isGroup ? "group" : "other";
                    members.Add(new Dictionary<string, object>
                    {
                        { "name", AttributeString(entry, "name") },
                        { "samaccountname", AttributeString(entry, "sAMAccountName") },
                        { "distinguishedname", dn },
                        { "type", type }
                    });
                }
                cookie = null;
                foreach (DirectoryControl control in response.Controls)
                {
                    var next = control as PageResultResponseControl;
                    if (next != null) { cookie = next.Cookie; break; }
                }
            }
            while (cookie != null && cookie.Length > 0);

            members.Sort((left, right) =>
            {
                var l = (Dictionary<string, object>)left;
                var r = (Dictionary<string, object>)right;
                int typeRank = StringComparer.Ordinal.Compare(
                    Convert.ToString(l["type"]), Convert.ToString(r["type"]));
                if (typeRank != 0) return typeRank;
                return StringComparer.OrdinalIgnoreCase.Compare(
                    Convert.ToString(l["name"]) ?? string.Empty,
                    Convert.ToString(r["name"]) ?? string.Empty);
            });

            return new Dictionary<string, object>
            {
                { "group", group },
                { "memberCount", members.Count },
                { "members", members }
            };
        }

        /// <summary>
        /// Resolves one named user (by sAMAccountName or name) to their full LDAP record.
        /// Emits a single-element list so the ADRecon-Users.json file keeps the same shape as
        /// the full inventory, and lets an operator pull a specific account on demand.
        /// </summary>
        private static object BuildUserRecord(LdapConnection connection,
            string baseDn, ReconConfig config)
        {
            string escaped = EscapeFilter(config.User);
            var userRequest = new SearchRequest(baseDn,
                "(&(objectCategory=user)(|(sAMAccountName=" + escaped + ")(name=" + escaped + ")))",
                SearchScope.Subtree, null);
            Pace(config);
            var userResponse = (SearchResponse)connection.SendRequest(userRequest);
            SearchResultEntry userEntry = null;
            if (userResponse != null)
            {
                foreach (SearchResultEntry entry in userResponse.Entries)
                {
                    userEntry = entry;
                    break;
                }
            }
            if (userEntry == null)
                throw new InvalidOperationException("User not found: " + config.User);

            var record = EntryToObject(userEntry, "users", config);
            return new List<object> { record };
        }

        private static string EscapeFilter(string value)
        {
            return value.Replace("\\", "\\5c").Replace("*", "\\2a")
                .Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");
        }

        private static List<object> BuildPasswordPolicies(LdapConnection connection,
            string baseDn, ReconConfig config)
        {
            var output = new List<object>();
            var domainRequest = new SearchRequest(baseDn, DOMAIN_FILTER, SearchScope.Base,
                new string[] { "name", "minPwdLength", "pwdHistoryLength", "maxPwdAge",
                    "minPwdAge", "pwdProperties", "lockoutThreshold", "lockoutDuration",
                    "lockOutObservationWindow" });
            Pace(config);
            var domainResponse = (SearchResponse)connection.SendRequest(domainRequest);
            foreach (SearchResultEntry entry in domainResponse.Entries)
                output.Add(PasswordPolicyRecord(entry, "Default domain", null));

            var psoRequest = new SearchRequest(baseDn, "(objectClass=msDS-PasswordSettings)",
                SearchScope.Subtree, new string[] { "name", "distinguishedName",
                    "msDS-PasswordSettingsPrecedence", "msDS-PSOAppliesTo",
                    "msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength",
                    "msDS-MaximumPasswordAge", "msDS-MinimumPasswordAge",
                    "msDS-PasswordComplexityEnabled", "msDS-PasswordReversibleEncryptionEnabled",
                    "msDS-LockoutThreshold", "msDS-LockoutDuration",
                    "msDS-LockoutObservationWindow" });
            var page = new PageResultRequestControl(config.PageSize > 0 ? config.PageSize : 500);
            psoRequest.Controls.Add(page);
            do
            {
                Pace(config);
                var response = (SearchResponse)connection.SendRequest(psoRequest);
                foreach (SearchResultEntry entry in response.Entries)
                    output.Add(PasswordPolicyRecord(entry, "Fine-grained",
                        "msDS-"));
                page.Cookie = ResponseCookie(response);
            }
            while (page.Cookie != null && page.Cookie.Length > 0);
            return output;
        }

        private static Dictionary<string, object> PasswordPolicyRecord(
            SearchResultEntry entry, string type, string prefix)
        {
            bool fine = prefix != null;
            long minimumLength = AttributeLong(entry,
                fine ? "msDS-MinimumPasswordLength" : "minPwdLength");
            long history = AttributeLong(entry,
                fine ? "msDS-PasswordHistoryLength" : "pwdHistoryLength");
            long lockout = AttributeLong(entry,
                fine ? "msDS-LockoutThreshold" : "lockoutThreshold");
            bool complexity = fine
                ? AttributeBool(entry, "msDS-PasswordComplexityEnabled")
                : (AttributeLong(entry, "pwdProperties") & 1) != 0;
            bool reversible = fine
                ? AttributeBool(entry, "msDS-PasswordReversibleEncryptionEnabled")
                : (AttributeLong(entry, "pwdProperties") & 16) != 0;
            var concerns = new List<object>();
            if (minimumLength < 14) concerns.Add("Minimum password length is below 14");
            if (history < 24) concerns.Add("Password history is below 24");
            if (lockout == 0) concerns.Add("Account lockout is disabled");
            if (!complexity) concerns.Add("Password complexity is disabled");
            if (reversible) concerns.Add("Reversible password encryption is enabled");
            var record = new Dictionary<string, object>
            {
                { "name", AttributeString(entry, "name") ?? type },
                { "type", type },
                { "minimumPasswordLength", minimumLength },
                { "passwordHistory", history },
                { "maximumPasswordAgeDays", IntervalDays(entry,
                    fine ? "msDS-MaximumPasswordAge" : "maxPwdAge") },
                { "minimumPasswordAgeDays", IntervalDays(entry,
                    fine ? "msDS-MinimumPasswordAge" : "minPwdAge") },
                { "complexityEnabled", complexity },
                { "reversibleEncryption", reversible },
                { "lockoutThreshold", lockout },
                { "lockoutDurationMinutes", IntervalMinutes(entry,
                    fine ? "msDS-LockoutDuration" : "lockoutDuration") },
                { "lockoutObservationMinutes", IntervalMinutes(entry,
                    fine ? "msDS-LockoutObservationWindow" : "lockOutObservationWindow") },
                { "concerns", concerns }
            };
            if (fine)
            {
                record["precedence"] = AttributeLong(entry,
                    "msDS-PasswordSettingsPrecedence");
                record["appliesTo"] = AttributeList(entry, "msDS-PSOAppliesTo");
            }
            return record;
        }

        private static List<object> BuildGpoAudit(LdapConnection connection,
            string baseDn, ReconConfig config)
        {
            var links = ReadGpoLinks(connection, baseDn, config.PageSize, config);
            var sidNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var output = new List<object>();
            var request = new SearchRequest("CN=Policies,CN=System," + baseDn,
                "(objectClass=groupPolicyContainer)", SearchScope.OneLevel,
                new string[] { "displayName", "name", "distinguishedName", "flags",
                    "versionNumber", "whenCreated", "whenChanged", "gPCFileSysPath",
                    "nTSecurityDescriptor" });
            request.Controls.Add(new SecurityDescriptorFlagControl(
                SecurityMasks.Owner | SecurityMasks.Dacl));
            var page = new PageResultRequestControl(config.PageSize > 0 ? config.PageSize : 500);
            request.Controls.Add(page);
            do
            {
                Pace(config);
                var response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    string dn = entry.DistinguishedName;
                    byte[] descriptor = AttributeBytes(entry, "nTSecurityDescriptor");
                    string ownerSid = DescriptorOwner(descriptor);
                    var writableBy = new List<object>();
                    foreach (AclFact fact in DangerousAclFacts(descriptor))
                    {
                        if (IsExpectedAdministrativeSid(fact.Sid)) continue;
                        writableBy.Add(new Dictionary<string, object>
                        {
                            { "principal", ResolveDirectorySid(connection, baseDn,
                                fact.Sid, sidNames, config) },
                            { "sid", fact.Sid }, { "right", fact.Right },
                            { "inherited", fact.Inherited }
                        });
                    }
                    List<object> applied;
                    if (!links.TryGetValue(dn, out applied)) applied = new List<object>();
                    long flags = AttributeLong(entry, "flags");
                    var concerns = new List<object>();
                    if (applied.Count == 0) concerns.Add("GPO is not linked");
                    if (flags == 3) concerns.Add("User and computer settings are disabled");
                    if (writableBy.Count > 0) concerns.Add("Non-administrative dangerous write access");
                    if (!string.IsNullOrEmpty(ownerSid) && !IsExpectedAdministrativeSid(ownerSid))
                        concerns.Add("Unexpected GPO owner");
                    output.Add(new Dictionary<string, object>
                    {
                        { "name", AttributeString(entry, "displayName")
                            ?? AttributeString(entry, "name") },
                        { "id", AttributeString(entry, "name") },
                        { "userSettingsEnabled", (flags & 1) == 0 },
                        { "computerSettingsEnabled", (flags & 2) == 0 },
                        { "version", AttributeLong(entry, "versionNumber") },
                        { "owner", ResolveDirectorySid(connection, baseDn, ownerSid, sidNames, config) },
                        { "ownerSid", ownerSid },
                        { "links", applied },
                        { "writableBy", writableBy },
                        { "whenCreated", NormalizeSingle(entry, "whenCreated") },
                        { "whenChanged", NormalizeSingle(entry, "whenChanged") },
                        { "concerns", concerns }
                    });
                }
                page.Cookie = ResponseCookie(response);
            }
            while (page.Cookie != null && page.Cookie.Length > 0);
            return output;
        }

        private static Dictionary<string, List<object>> ReadGpoLinks(
            LdapConnection connection, string baseDn, int pageSize, ReconConfig config)
        {
            var output = new Dictionary<string, List<object>>(StringComparer.OrdinalIgnoreCase);
            var request = new SearchRequest(baseDn,
                "(|(objectClass=domainDNS)(objectClass=organizationalUnit))",
                SearchScope.Subtree, new string[] { "name", "distinguishedName", "gPLink",
                    "gPOptions" });
            var page = new PageResultRequestControl(pageSize > 0 ? pageSize : 500);
            request.Controls.Add(page);
            do
            {
                Pace(config);
                var response = (SearchResponse)connection.SendRequest(request);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    string raw = AttributeString(entry, "gPLink");
                    if (string.IsNullOrEmpty(raw)) continue;
                    foreach (Match match in Regex.Matches(raw,
                        @"\[LDAP://(?<dn>[^;]+);(?<options>\d+)\]",
                        RegexOptions.IgnoreCase))
                    {
                        string gpoDn = match.Groups["dn"].Value;
                        int options;
                        int.TryParse(match.Groups["options"].Value, out options);
                        List<object> values;
                        if (!output.TryGetValue(gpoDn, out values))
                        {
                            values = new List<object>();
                            output[gpoDn] = values;
                        }
                        values.Add(new Dictionary<string, object>
                        {
                            { "target", entry.DistinguishedName },
                            { "enabled", (options & 1) == 0 },
                            { "enforced", (options & 2) != 0 },
                            { "blockInheritance", (AttributeLong(entry, "gPOptions") & 1) != 0 }
                        });
                    }
                }
                page.Cookie = ResponseCookie(response);
            }
            while (page.Cookie != null && page.Cookie.Length > 0);
            return output;
        }

        private static byte CategoryFileId(string target)
        {
            if (target == "domain") return 10;
            if (target == "users") return 20;
            if (target == "computers") return 21;
            if (target == "groups") return 22;
            if (target == "trusts") return 23;
            if (target == "serviceaccounts") return 24;
            throw new ArgumentException("Unsupported inventory target: " + target, "target");
        }

        private static List<object> BuildPrivilegedGroups(Dictionary<string, List<object>> data)
        {
            var output = new List<object>();
            List<object> groups;
            if (!data.TryGetValue("groups", out groups) || groups == null)
                return output;

            var index = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
            var kinds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            IndexCategory(data, "users", "user", index, kinds);
            IndexCategory(data, "computers", "computer", index, kinds);
            IndexCategory(data, "groups", "group", index, kinds);

            string[] priority = {
                "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
                "DnsAdmins", "Account Operators", "Server Operators", "Backup Operators",
                "Print Operators", "Group Policy Creator Owners", "Key Admins",
                "Enterprise Key Admins", "Protected Users"
            };
            foreach (string wanted in priority)
            {
                Dictionary<string, object> match = null;
                foreach (object item in groups)
                {
                    var group = item as Dictionary<string, object>;
                    if (group == null) continue;
                    string name = GetText(group, "samaccountname") ?? GetText(group, "name");
                    if (string.Equals(name, wanted, StringComparison.OrdinalIgnoreCase))
                    {
                        match = group;
                        break;
                    }
                }
                if (match == null) continue;
                List<object> members = AsList(GetValue(match, "member"));
                var directUsers = new List<object>();
                var directGroups = new List<object>();
                var directComputers = new List<object>();
                var directServiceAccounts = new List<object>();
                var unresolved = new List<object>();
                foreach (object member in members)
                {
                    Dictionary<string, object> principal = ResolvePrincipal(
                        Convert.ToString(member), index, kinds);
                    var directPath = new List<object>
                    {
                        GetText(principal, "samAccountName")
                            ?? GetText(principal, "name") ?? Convert.ToString(member),
                        GetText(match, "samaccountname") ?? GetText(match, "name")
                    };
                    principal["accessPath"] = directPath;
                    principal["membershipDepth"] = 1;
                    principal["membershipType"] = "direct";
                    AddPrincipalByType(principal, directUsers, directGroups, directComputers,
                        directServiceAccounts, unresolved);
                }
                var effective = new List<object>();
                var visitedGroups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var seenPrincipals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var initialPath = new List<object>
                {
                    GetText(match, "samaccountname") ?? GetText(match, "name")
                };
                CollectEffectiveMembers(match, index, kinds, visitedGroups, seenPrincipals,
                    effective, initialPath);
                var effectiveUsers = new List<object>();
                var effectiveGroups = new List<object>();
                var effectiveComputers = new List<object>();
                var effectiveServiceAccounts = new List<object>();
                foreach (object principalValue in effective)
                    AddPrincipalByType(principalValue as Dictionary<string, object>,
                        effectiveUsers, effectiveGroups, effectiveComputers,
                        effectiveServiceAccounts, unresolved);
                output.Add(new Dictionary<string, object>
                {
                    { "name", GetText(match, "name") },
                    { "samAccountName", GetText(match, "samaccountname") },
                    { "distinguishedName", GetText(match, "distinguishedname") },
                    { "objectSid", GetText(match, "objectsid") },
                    { "directMemberCount", members.Count },
                    { "directUsers", directUsers },
                    { "directGroups", directGroups },
                    { "directComputers", directComputers },
                    { "directServiceAccounts", directServiceAccounts },
                    { "effectiveMemberCount", effective.Count },
                    { "effectiveUsers", effectiveUsers },
                    { "effectiveComputers", effectiveComputers },
                    { "effectiveServiceAccounts", effectiveServiceAccounts },
                    { "unresolvedMembers", unresolved },
                    { "membershipAnalysis", "recursive-membership-from-returned-group-edges" },
                    { "effectiveMemberDefinition",
                        "Users, computers and service accounts with a direct or nested membership path to this group." }
                });
            }
            return output;
        }

        private static void IndexCategory(Dictionary<string, List<object>> data, string category,
            string kind, Dictionary<string, Dictionary<string, object>> index,
            Dictionary<string, string> kinds)
        {
            List<object> items;
            if (!data.TryGetValue(category, out items) || items == null) return;
            foreach (object item in items)
            {
                var entry = item as Dictionary<string, object>;
                string dn = GetText(entry, "distinguishedname");
                if (entry == null || string.IsNullOrEmpty(dn)) continue;
                index[dn] = entry;
                kinds[dn] = kind;
            }
        }

        private static void AddPrincipalByType(Dictionary<string, object> principal,
            List<object> users, List<object> groups, List<object> computers,
            List<object> serviceAccounts, List<object> unresolved)
        {
            string type = GetText(principal, "type");
            if (string.Equals(type, "user", StringComparison.OrdinalIgnoreCase))
                users.Add(principal);
            else if (string.Equals(type, "group", StringComparison.OrdinalIgnoreCase))
                groups.Add(principal);
            else if (string.Equals(type, "computer", StringComparison.OrdinalIgnoreCase))
                computers.Add(principal);
            else if (string.Equals(type, "service-account", StringComparison.OrdinalIgnoreCase))
                serviceAccounts.Add(principal);
            else
                AddUniquePrincipal(unresolved, principal);
        }

        private static void AddUniquePrincipal(List<object> output,
            Dictionary<string, object> principal)
        {
            string dn = GetText(principal, "distinguishedName") ?? string.Empty;
            foreach (object item in output)
                if (string.Equals(GetText(item as Dictionary<string, object>, "distinguishedName"),
                    dn, StringComparison.OrdinalIgnoreCase)) return;
            output.Add(principal);
        }

        private static List<object> CombinedEffectivePrincipals(Dictionary<string, object> group)
        {
            var output = new List<object>();
            output.AddRange(AsList(GetValue(group, "effectiveUsers")));
            output.AddRange(AsList(GetValue(group, "effectiveComputers")));
            output.AddRange(AsList(GetValue(group, "effectiveServiceAccounts")));
            output.AddRange(AsList(GetValue(group, "unresolvedMembers")));
            return output;
        }

        private static List<object> BuildPrivilegedMembers(List<object> privileged)
        {
            var output = new List<object>();
            foreach (object item in privileged)
            {
                var group = item as Dictionary<string, object>;
                if (group == null) continue;
                List<object> effective = CombinedEffectivePrincipals(group);
                if (effective.Count == 0) continue;

                var names = new List<object>();
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (object value in effective)
                {
                    var principal = value as Dictionary<string, object>;
                    if (principal == null) continue;
                    string name = GetText(principal, "samAccountName")
                        ?? GetText(principal, "name")
                        ?? GetText(principal, "distinguishedName");
                    if (string.IsNullOrEmpty(name) || !seen.Add(name)) continue;
                    names.Add(name);
                }
                if (names.Count == 0) continue;

                output.Add(new Dictionary<string, object>
                {
                    { "group", GetText(group, "name") },
                    { "count", names.Count },
                    { "members", names }
                });
            }
            return output;
        }

        // ── BloodHound CE v5 output ──────────────────────────────────────────────────

        private static List<ReconFile> RunFull(Dictionary<string, List<object>> data,
            EndpointPool pool, string baseDn, ReconConfig config)
        {
            string domainName = BaseDnToDomain(baseDn);
            var files = new List<ReconFile>();

            if (config.Bloodhound)
            {
                // BloodHound mode: produce one zip with all four BH entity files.
                string domainSid = ResolveDomainSid(data);
                var dnSid = BuildDnSidIndex(data);
                var dnType = BuildDnTypeIndex(data);
                Dictionary<string, List<object>> aclMap = null;
                if (config.Acls)
                {
                    aclMap = new Dictionary<string, List<object>>(StringComparer.OrdinalIgnoreCase);
                    var sidTypes = BuildSidTypeIndex(data);
                    try { CollectAllAcls(aclMap, data, pool, config, sidTypes); }
                    catch (Exception) { }
                }
                List<object> bhGpos = null;
                List<object> bhOus = null;
                try
                {
                    using (LdapConnection connection = OpenBound(pool, config))
                    {
                        bhGpos = BuildBhGpos(connection, baseDn, domainName, config);
                        bhOus  = BuildBhOus(connection, baseDn, domainName, config);
                    }
                }
                catch (Exception) { }
                files.Add(FileRaw(45, BuildBloodHoundZip(data, baseDn, domainSid, domainName, dnSid, dnType, aclMap, bhGpos, bhOus)));
            }
            else
            {
                // Default mode: produce the original inventory JSON files.
                AddDataFile(files, data, "domain", 10);
                AddDataFile(files, data, "users", 20);
                AddDataFile(files, data, "computers", 21);
                AddDataFile(files, data, "groups", 22);
                AddDataFile(files, data, "trusts", 23);
                AddDataFile(files, data, "serviceaccounts", 24);
                try
                {
                    using (LdapConnection connection = OpenBound(pool, config))
                        files.Add(File(25, BuildPasswordPolicies(connection, baseDn, config)));
                }
                catch (Exception) { }
                AddDataFile(files, data, "gpos", 26);
            }

            // Always produce high-value groups and summary.
            List<object> privileged = BuildPrivilegedGroups(data);
            List<object> privilegedMembers = BuildPrivilegedMembers(privileged);
            files.Add(File(44, BuildSummary(data, domainName, privilegedMembers)));

            return files;
        }

        private static byte[] BuildBloodHoundZip(
            Dictionary<string, List<object>> data, string baseDn,
            string domainSid, string domainName,
            Dictionary<string, string> dnSid, Dictionary<string, string> dnType,
            Dictionary<string, List<object>> aclMap,
            List<object> bhGpos, List<object> bhOus)
        {
            var entries = new List<Tuple<string, object>>
            {
                Tuple.Create("users.json",    (object)BhWrap("users",    BuildBhUsers(data, domainSid, domainName, aclMap))),
                Tuple.Create("computers.json",(object)BhWrap("computers",BuildBhComputers(data, domainSid, domainName, aclMap))),
                Tuple.Create("groups.json",   (object)BhWrap("groups",   BuildBhGroups(data, domainSid, domainName, dnSid, dnType, aclMap))),
                Tuple.Create("domains.json",  (object)BhWrap("domains",  BuildBhDomains(data, baseDn, domainName, aclMap)))
            };
            if (bhGpos != null && bhGpos.Count > 0)
                entries.Add(Tuple.Create("gpos.json", (object)BhWrap("gpos", bhGpos)));
            if (bhOus != null && bhOus.Count > 0)
                entries.Add(Tuple.Create("ous.json", (object)BhWrap("ous", bhOus)));
            using (var ms = new MemoryStream())
            {
                using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, true))
                {
                    foreach (var pair in entries)
                    {
                        ZipArchiveEntry zipEntry = zip.CreateEntry(pair.Item1, CompressionLevel.Fastest);
                        using (Stream stream = zipEntry.Open())
                        {
                            byte[] bytes = Encoding.UTF8.GetBytes(JsonWriter.Serialize(pair.Item2));
                            stream.Write(bytes, 0, bytes.Length);
                        }
                    }
                }
                return ms.ToArray();
            }
        }

        private static Dictionary<string, object> BuildSummary(
            Dictionary<string, List<object>> data, string domainName,
            List<object> privilegedMembers)
        {
            List<object> users, computers, groups, trusts;
            data.TryGetValue("users", out users); users = users ?? new List<object>();
            data.TryGetValue("computers", out computers); computers = computers ?? new List<object>();
            data.TryGetValue("groups", out groups); groups = groups ?? new List<object>();
            data.TryGetValue("trusts", out trusts);

            var findings = new List<object>();

            // Scan users
            var asrep = new List<string>();
            var kerberoastable = new List<string>();
            var unconstrainedUsers = new List<string>();
            int enabledUsers = 0, adminCountUsers = 0;
            foreach (object item in users)
            {
                var e = item as Dictionary<string, object>;
                if (e == null) continue;
                long uac = 0; TryLong(e, "useraccountcontrol", out uac);
                bool disabled = BoolTrue(e, "disabled");
                string sam = GetText(e, "samaccountname") ?? GetText(e, "name") ?? string.Empty;
                if (!disabled) enabledUsers++;
                if (BhAdminCount(e)) adminCountUsers++;
                if (!disabled && (uac & 0x400000) != 0) asrep.Add(sam);
                if (!disabled && AsList(GetValue(e, "serviceprincipalname")).Count > 0) kerberoastable.Add(sam);
                if (!disabled && (uac & 0x80000) != 0) unconstrainedUsers.Add(sam);
            }

            // Scan computers
            var unconstrainedComputers = new List<string>();
            int enabledComputers = 0;
            foreach (object item in computers)
            {
                var e = item as Dictionary<string, object>;
                if (e == null) continue;
                long uac = 0; TryLong(e, "useraccountcontrol", out uac);
                if (!BoolTrue(e, "disabled")) enabledComputers++;
                // Unconstrained non-DC computers
                if ((uac & 0x80000) != 0 && (uac & 0x2000) == 0)
                    unconstrainedComputers.Add(GetText(e, "samaccountname") ?? GetText(e, "name") ?? string.Empty);
            }

            var allUnconstrained = new List<string>(unconstrainedUsers);
            allUnconstrained.AddRange(unconstrainedComputers);

            if (allUnconstrained.Count > 0)
                findings.Add(QuickFinding("critical", "unconstrained-delegation",
                    "Unconstrained delegation principals: " + allUnconstrained.Count,
                    "Any Kerberos TGT passing through these principals can be extracted from memory. Coerce authentication from a privileged account to capture and reuse the TGT.",
                    allUnconstrained));
            if (asrep.Count > 0)
                findings.Add(QuickFinding("high", "asrep-roastable",
                    "AS-REP roastable accounts: " + asrep.Count,
                    "No Kerberos pre-authentication required. Request a no-preauth TGT and crack the AS-REP hash offline.",
                    asrep));
            if (kerberoastable.Count > 0)
                findings.Add(QuickFinding("high", "kerberoastable",
                    "Kerberoastable accounts: " + kerberoastable.Count,
                    "Service accounts with SPNs. Request a service ticket and crack the hash offline; prioritise accounts with old passwords.",
                    kerberoastable));

            // Password policy findings from domain object
            var domain = FirstObject(data, "domain");
            if (domain != null)
            {
                long quota = 0;
                if (TryLong(domain, "ms-ds-machineaccountquota", out quota) && quota > 0)
                    findings.Add(QuickFinding("medium", "machine-account-quota",
                        "Machine account quota is " + quota,
                        "Any authenticated user can join up to " + quota + " machine(s). Enables NTLM relay and RBCD attacks.",
                        new List<string> { domainName }));
                long minPwd = 0;
                if (TryLong(domain, "minpwdlength", out minPwd) && minPwd < 14)
                    findings.Add(QuickFinding("high", "weak-password-length",
                        "Minimum password length is " + minPwd + " (below 14)",
                        "Short minimum length increases offline crack success rate.",
                        new List<string> { "Default domain policy" }));
                long lockout = -1;
                if (TryLong(domain, "lockoutthreshold", out lockout) && lockout == 0)
                    findings.Add(QuickFinding("high", "no-account-lockout",
                        "Account lockout is disabled",
                        "No lockout enables unlimited password spraying against all accounts.",
                        new List<string> { "Default domain policy" }));
            }

            findings.Sort((left, right) =>
            {
                int l = QuickSeverityRank(GetText(left as Dictionary<string, object>, "severity"));
                int r = QuickSeverityRank(GetText(right as Dictionary<string, object>, "severity"));
                return r.CompareTo(l);
            });

            return new Dictionary<string, object>
            {
                { "domain", domainName },
                { "timestamp", DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture) },
                { "stats", new Dictionary<string, object>
                    {
                        { "users", new Dictionary<string, object>
                            {
                                { "total", users.Count }, { "enabled", enabledUsers },
                                { "adminCount", adminCountUsers },
                                { "asrepRoastable", asrep.Count },
                                { "kerberoastable", kerberoastable.Count },
                                { "unconstrainedDelegation", unconstrainedUsers.Count }
                            }
                        },
                        { "computers", new Dictionary<string, object>
                            {
                                { "total", computers.Count }, { "enabled", enabledComputers },
                                { "unconstrainedDelegation", unconstrainedComputers.Count }
                            }
                        },
                        { "groups", new Dictionary<string, object> { { "total", groups.Count } } },
                        { "trusts", new Dictionary<string, object> { { "total", trusts != null ? trusts.Count : 0 } } }
                    }
                },
                { "findingCount", findings.Count },
                { "findings", findings },
                { "privilegedGroups", privilegedMembers ?? new List<object>() }
            };
        }

        private static Dictionary<string, object> BhWrap(string type, List<object> items)
        {
            return new Dictionary<string, object>
            {
                { "data", items },
                { "meta", new Dictionary<string, object>
                    {
                        { "methods", 0 },
                        { "type", type },
                        { "count", items.Count },
                        { "version", 5 }
                    }
                }
            };
        }

        private static List<object> BuildBhUsers(
            Dictionary<string, List<object>> data, string domainSid, string domainName,
            Dictionary<string, List<object>> aclMap)
        {
            var result = new List<object>();
            List<object> users;
            if (!data.TryGetValue("users", out users) || users == null) return result;
            foreach (object item in users)
            {
                var entry = item as Dictionary<string, object>;
                if (entry == null) continue;
                string sid = GetText(entry, "objectsid");
                if (string.IsNullOrEmpty(sid)) continue;
                string sam = GetText(entry, "samaccountname") ?? string.Empty;
                string dn  = GetText(entry, "distinguishedname") ?? string.Empty;
                string name = string.IsNullOrEmpty(domainName)
                    ? sam.ToUpperInvariant()
                    : sam.ToUpperInvariant() + "@" + domainName;
                long uac = 0;
                TryLong(entry, "useraccountcontrol", out uac);
                var spns = AsList(GetValue(entry, "serviceprincipalname"));
                string pgSid = null;
                long pgId = 0;
                if (TryLong(entry, "primarygroupid", out pgId) && !string.IsNullOrEmpty(domainSid))
                    pgSid = domainSid + "-" + pgId;
                var sidHistory = new List<object>();
                foreach (object sh in AsList(GetValue(entry, "sidhistory")))
                {
                    string s = Convert.ToString(sh);
                    if (!string.IsNullOrEmpty(s))
                        sidHistory.Add(new Dictionary<string, object>
                            { { "ObjectIdentifier", s }, { "ObjectType", "Base" } });
                }
                var allowedDelegate = new List<object>();
                foreach (object spn in AsList(GetValue(entry, "msds-allowedtodelegateto")))
                {
                    string s = Convert.ToString(spn);
                    if (!string.IsNullOrEmpty(s)) allowedDelegate.Add(s);
                }
                var props = new Dictionary<string, object>
                {
                    { "domain", domainName }, { "name", name },
                    { "distinguishedname", dn }, { "samaccountname", sam },
                    { "enabled", !BoolTrue(entry, "disabled") },
                    { "lastlogon", BhTimestamp(GetText(entry, "lastlogon")) },
                    { "lastlogontimestamp", BhTimestamp(GetText(entry, "lastlogontimestamp")) },
                    { "pwdlastset", BhTimestamp(GetText(entry, "pwdlastset")) },
                    { "dontreqpreauth", (uac & 0x400000) != 0 },
                    { "passwordnotreqd", (uac & 0x20) != 0 },
                    { "sensitive", (uac & 0x100000) != 0 },
                    { "serviceprincipalnames", spns }, { "hasspn", spns.Count > 0 },
                    { "admincount", BhAdminCount(entry) },
                    { "unconstraineddelegation", (uac & 0x80000) != 0 },
                    { "trustedtoauth", (uac & 0x1000000) != 0 },
                    { "objectid", sid }, { "domainsid", domainSid }, { "highvalue", false }
                };
                result.Add(new Dictionary<string, object>
                {
                    { "ObjectIdentifier", sid }, { "Properties", props },
                    { "PrimaryGroupSID", pgSid }, { "SPNTargets", new List<object>() },
                    { "HasSIDHistory", sidHistory }, { "IsACLProtected", false },
                    { "Aces", BhAces(dn, aclMap) }, { "AllowedToDelegate", allowedDelegate }
                });
            }
            return result;
        }

        private static List<object> BuildBhComputers(
            Dictionary<string, List<object>> data, string domainSid, string domainName,
            Dictionary<string, List<object>> aclMap)
        {
            var result = new List<object>();
            List<object> computers;
            if (!data.TryGetValue("computers", out computers) || computers == null) return result;
            foreach (object item in computers)
            {
                var entry = item as Dictionary<string, object>;
                if (entry == null) continue;
                string sid = GetText(entry, "objectsid");
                if (string.IsNullOrEmpty(sid)) continue;
                string sam = GetText(entry, "samaccountname") ?? string.Empty;
                string dn  = GetText(entry, "distinguishedname") ?? string.Empty;
                string dns = GetText(entry, "dnshostname");
                string name = !string.IsNullOrEmpty(dns) ? dns.ToUpperInvariant()
                    : (sam.TrimEnd('$').ToUpperInvariant()
                        + (string.IsNullOrEmpty(domainName) ? "" : "." + domainName));
                long uac = 0;
                TryLong(entry, "useraccountcontrol", out uac);
                string pgSid = null;
                long pgId = 0;
                if (TryLong(entry, "primarygroupid", out pgId) && !string.IsNullOrEmpty(domainSid))
                    pgSid = domainSid + "-" + pgId;
                var sidHistory = new List<object>();
                foreach (object sh in AsList(GetValue(entry, "sidhistory")))
                {
                    string s = Convert.ToString(sh);
                    if (!string.IsNullOrEmpty(s))
                        sidHistory.Add(new Dictionary<string, object>
                            { { "ObjectIdentifier", s }, { "ObjectType", "Base" } });
                }
                var allowedDelegate = new List<object>();
                foreach (object spn in AsList(GetValue(entry, "msds-allowedtodelegateto")))
                {
                    string s = Convert.ToString(spn);
                    if (!string.IsNullOrEmpty(s)) allowedDelegate.Add(s);
                }
                var allowedAct = new List<object>();
                foreach (object rbcd in AsList(GetValue(entry, "msds-allowedtoactonbehalfofotheridentity")))
                {
                    string s = Convert.ToString(rbcd);
                    if (!string.IsNullOrEmpty(s) && s.StartsWith("S-", StringComparison.Ordinal))
                        allowedAct.Add(new Dictionary<string, object>
                            { { "ObjectIdentifier", s }, { "ObjectType", "Base" } });
                }
                var empty = new Dictionary<string, object>
                {
                    { "Results", new List<object>() }, { "Collected", false }, { "FailureReason", null }
                };
                var props = new Dictionary<string, object>
                {
                    { "domain", domainName }, { "name", name },
                    { "distinguishedname", dn }, { "samaccountname", sam },
                    { "enabled", !BoolTrue(entry, "disabled") },
                    { "lastlogon", BhTimestamp(GetText(entry, "lastlogon")) },
                    { "lastlogontimestamp", BhTimestamp(GetText(entry, "lastlogontimestamp")) },
                    { "pwdlastset", BhTimestamp(GetText(entry, "pwdlastset")) },
                    { "operatingsystem", GetText(entry, "operatingsystem") },
                    { "haslaps", false },
                    { "admincount", BhAdminCount(entry) },
                    { "unconstraineddelegation", (uac & 0x80000) != 0 },
                    { "trustedtoauth", (uac & 0x1000000) != 0 },
                    { "objectid", sid }, { "domainsid", domainSid }, { "highvalue", false }
                };
                result.Add(new Dictionary<string, object>
                {
                    { "ObjectIdentifier", sid }, { "Properties", props },
                    { "PrimaryGroupSID", pgSid },
                    { "Sessions", empty }, { "PrivilegedSessions", empty },
                    { "RegistrySessions", empty }, { "LocalAdmins", empty },
                    { "RemoteDesktopUsers", empty }, { "DcomUsers", empty },
                    { "PSRemoteUsers", empty },
                    { "AllowedToDelegate", allowedDelegate }, { "AllowedToAct", allowedAct },
                    { "HasSIDHistory", sidHistory }, { "IsACLProtected", false },
                    { "Aces", BhAces(dn, aclMap) }, { "Status", null }
                });
            }
            return result;
        }

        private static List<object> BuildBhGroups(
            Dictionary<string, List<object>> data, string domainSid, string domainName,
            Dictionary<string, string> dnSid, Dictionary<string, string> dnType,
            Dictionary<string, List<object>> aclMap)
        {
            var result = new List<object>();
            List<object> groups;
            if (!data.TryGetValue("groups", out groups) || groups == null) return result;
            foreach (object item in groups)
            {
                var entry = item as Dictionary<string, object>;
                if (entry == null) continue;
                string sid = GetText(entry, "objectsid");
                if (string.IsNullOrEmpty(sid)) continue;
                string sam = GetText(entry, "samaccountname") ?? string.Empty;
                string dn  = GetText(entry, "distinguishedname") ?? string.Empty;
                string name = string.IsNullOrEmpty(domainName)
                    ? sam.ToUpperInvariant()
                    : sam.ToUpperInvariant() + "@" + domainName;
                var members = new List<object>();
                foreach (object raw in AsList(GetValue(entry, "member")))
                {
                    string memberDn = Convert.ToString(raw);
                    if (string.IsNullOrEmpty(memberDn)) continue;
                    string memberSid;
                    if (!dnSid.TryGetValue(memberDn, out memberSid)) memberSid = memberDn;
                    string memberType;
                    if (!dnType.TryGetValue(memberDn, out memberType)) memberType = "Base";
                    members.Add(new Dictionary<string, object>
                        { { "ObjectIdentifier", memberSid }, { "ObjectType", memberType } });
                }
                var props = new Dictionary<string, object>
                {
                    { "domain", domainName }, { "name", name },
                    { "distinguishedname", dn }, { "samaccountname", sam },
                    { "admincount", BhAdminCount(entry) },
                    { "objectid", sid }, { "domainsid", domainSid },
                    { "highvalue", IsBhHighValueGroup(sam) }
                };
                result.Add(new Dictionary<string, object>
                {
                    { "ObjectIdentifier", sid }, { "Properties", props },
                    { "Members", members }, { "IsACLProtected", false },
                    { "Aces", BhAces(dn, aclMap) }
                });
            }
            return result;
        }

        private static List<object> BuildBhDomains(
            Dictionary<string, List<object>> data, string baseDn, string domainName,
            Dictionary<string, List<object>> aclMap)
        {
            var result = new List<object>();
            var domain = FirstObject(data, "domain");
            string sid  = domain != null ? GetText(domain, "objectsid") : null;
            string dn   = domain != null ? GetText(domain, "distinguishedname") : baseDn;
            if (string.IsNullOrEmpty(dn)) dn = baseDn;
            var trusts = new List<object>();
            List<object> trustItems;
            if (data.TryGetValue("trusts", out trustItems) && trustItems != null)
            {
                foreach (object item in trustItems)
                {
                    var t = item as Dictionary<string, object>;
                    if (t == null) continue;
                    long trustDir = 0; TryLong(t, "trustdirection", out trustDir);
                    long trustType = 0; TryLong(t, "trusttype", out trustType);
                    trusts.Add(new Dictionary<string, object>
                    {
                        { "TargetDomainSid", GetText(t, "securityidentifier") },
                        { "TargetDomainName", (GetText(t, "name") ?? string.Empty).ToUpperInvariant() },
                        { "IsTransitive", true },
                        { "SidFilteringEnabled", false },
                        { "TrustDirection", (int)trustDir },
                        { "TrustType", (int)trustType }
                    });
                }
            }
            var props = new Dictionary<string, object>
            {
                { "domain", domainName }, { "name", domainName },
                { "distinguishedname", dn }, { "objectid", sid }, { "highvalue", true }
            };
            result.Add(new Dictionary<string, object>
            {
                { "ObjectIdentifier", sid }, { "Properties", props },
                { "ChildObjects", new List<object>() }, { "Trusts", trusts },
                { "IsACLProtected", false }, { "Aces", BhAces(dn, aclMap) },
                { "Links", new List<object>() }
            });
            return result;
        }

        private static List<object> BuildBhGpos(
            LdapConnection connection, string baseDn, string domainName, ReconConfig config)
        {
            var result = new List<object>();
            var req = new SearchRequest(
                "CN=Policies,CN=System," + baseDn,
                "(objectClass=groupPolicyContainer)",
                SearchScope.OneLevel,
                AddAttributeNoise(new string[] {
                    "name", "displayName", "distinguishedName",
                    "whenCreated", "whenChanged", "gPCFileSysPath", "flags", "description" }));
            var page = new PageResultRequestControl(config.PageSize > 0 ? config.PageSize : 500);
            req.Controls.Add(page);
            do
            {
                Pace(config);
                var resp = (SearchResponse)connection.SendRequest(req);
                foreach (SearchResultEntry entry in resp.Entries)
                {
                    string guid = AttributeString(entry, "name"); // e.g. {31B2F340-...}
                    if (string.IsNullOrEmpty(guid)) continue;
                    string dn = entry.DistinguishedName;
                    string displayName = AttributeString(entry, "displayName") ?? guid;
                    string name = string.IsNullOrEmpty(domainName)
                        ? displayName.ToUpperInvariant()
                        : displayName.ToUpperInvariant() + "@" + domainName;
                    var props = new Dictionary<string, object>
                    {
                        { "domain", domainName }, { "name", name },
                        { "distinguishedname", dn }, { "highvalue", false },
                        { "description", AttributeString(entry, "description") },
                        { "gpcpath", AttributeString(entry, "gPCFileSysPath") },
                        { "whencreated", BhTimestamp(Convert.ToString(NormalizeSingle(entry, "whenCreated"))) },
                        { "whenchanged", BhTimestamp(Convert.ToString(NormalizeSingle(entry, "whenChanged"))) }
                    };
                    result.Add(new Dictionary<string, object>
                    {
                        { "ObjectIdentifier", guid }, { "Properties", props },
                        { "Aces", new List<object>() }, { "IsDeleted", false },
                        { "IsACLProtected", false }, { "ContainedBy", null }
                    });
                }
                page.Cookie = ResponseCookie(resp);
            }
            while (page.Cookie != null && page.Cookie.Length > 0);
            return result;
        }

        private static List<object> BuildBhOus(
            LdapConnection connection, string baseDn, string domainName, ReconConfig config)
        {
            var result = new List<object>();
            var req = new SearchRequest(baseDn,
                "(objectClass=organizationalUnit)",
                SearchScope.Subtree,
                AddAttributeNoise(new string[] {
                    "name", "distinguishedName", "objectGUID",
                    "whenCreated", "whenChanged", "description", "gPLink", "gPOptions" }));
            var page = new PageResultRequestControl(config.PageSize > 0 ? config.PageSize : 500);
            req.Controls.Add(page);
            do
            {
                Pace(config);
                var resp = (SearchResponse)connection.SendRequest(req);
                foreach (SearchResultEntry entry in resp.Entries)
                {
                    byte[] guidBytes = AttributeBytes(entry, "objectGUID");
                    if (guidBytes == null || guidBytes.Length != 16) continue;
                    string guidStr = new Guid(guidBytes).ToString("D").ToUpperInvariant();
                    string dn = entry.DistinguishedName;
                    string ouName = AttributeString(entry, "name") ?? string.Empty;
                    string name = string.IsNullOrEmpty(domainName)
                        ? ouName.ToUpperInvariant()
                        : ouName.ToUpperInvariant() + "@" + domainName;
                    // Parse gPLink: [LDAP://CN={GUID},CN=Policies,...;options]
                    var links = new List<object>();
                    string gpLink = AttributeString(entry, "gPLink");
                    if (!string.IsNullOrEmpty(gpLink))
                    {
                        foreach (Match m in Regex.Matches(gpLink,
                            @"\[LDAP://CN=(?<guid>\{[^}]+\})[^;]*;(?<opt>\d+)\]",
                            RegexOptions.IgnoreCase))
                        {
                            int opt;
                            int.TryParse(m.Groups["opt"].Value, out opt);
                            links.Add(new Dictionary<string, object>
                            {
                                { "GUID", m.Groups["guid"].Value.ToUpperInvariant() },
                                { "IsEnforced", (opt & 2) != 0 }
                            });
                        }
                    }
                    var props = new Dictionary<string, object>
                    {
                        { "domain", domainName }, { "name", name },
                        { "distinguishedname", dn }, { "highvalue", false },
                        { "description", AttributeString(entry, "description") },
                        { "whencreated", BhTimestamp(Convert.ToString(NormalizeSingle(entry, "whenCreated"))) },
                        { "whenchanged", BhTimestamp(Convert.ToString(NormalizeSingle(entry, "whenChanged"))) }
                    };
                    result.Add(new Dictionary<string, object>
                    {
                        { "ObjectIdentifier", guidStr }, { "Properties", props },
                        { "Links", links }, { "Aces", new List<object>() },
                        { "ChildObjects", new List<object>() }, { "IsDeleted", false },
                        { "IsACLProtected", false }, { "ContainedBy", null }
                    });
                }
                page.Cookie = ResponseCookie(resp);
            }
            while (page.Cookie != null && page.Cookie.Length > 0);
            return result;
        }

        // ── BH helpers ───────────────────────────────────────────────────────────────

        private static long BhTimestamp(string value)
        {
            if (string.IsNullOrEmpty(value) || value == "Never"
                || value == "Password must change at next logon") return -1;
            DateTime dt;
            if (!DateTime.TryParseExact(value, "yyyy-MM-dd HH:mm:ss 'UTC'",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out dt))
                return -1;
            return (long)(dt - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }

        private static bool BhAdminCount(Dictionary<string, object> entry)
        {
            object val = GetValue(entry, "admincount");
            if (val == null) return false;
            string s = Convert.ToString(val);
            return s == "1" || string.Equals(s, "true", StringComparison.OrdinalIgnoreCase);
        }

        private static bool BoolTrue(Dictionary<string, object> entry, string key)
        {
            object val = GetValue(entry, key);
            return val is bool && (bool)val;
        }

        private static bool IsBhHighValueGroup(string sam)
        {
            if (string.IsNullOrEmpty(sam)) return false;
            string u = sam.ToUpperInvariant();
            return u == "DOMAIN ADMINS" || u == "ENTERPRISE ADMINS" || u == "SCHEMA ADMINS"
                || u == "ADMINISTRATORS" || u == "DOMAIN CONTROLLERS"
                || u == "ENTERPRISE DOMAIN CONTROLLERS" || u == "BACKUP OPERATORS"
                || u == "ACCOUNT OPERATORS" || u == "PRINT OPERATORS" || u == "SERVER OPERATORS"
                || u == "GROUP POLICY CREATOR OWNERS";
        }

        private static string ResolveDomainSid(Dictionary<string, List<object>> data)
        {
            var domain = FirstObject(data, "domain");
            if (domain != null)
            {
                string s = GetText(domain, "objectsid");
                if (!string.IsNullOrEmpty(s)) return s;
            }
            foreach (string category in new[] { "users", "computers" })
            {
                List<object> items;
                if (!data.TryGetValue(category, out items) || items == null) continue;
                foreach (object item in items)
                {
                    string sid = GetText(item as Dictionary<string, object>, "objectsid");
                    if (!string.IsNullOrEmpty(sid))
                    {
                        int dash = sid.LastIndexOf('-');
                        if (dash > 0) return sid.Substring(0, dash);
                    }
                }
            }
            return null;
        }

        // Extracts the value from the first RDN component, handling \, escapes.
        // e.g. "CN=Hodges\, John,OU=..." → "Hodges, John"
        private static string FirstDnValue(string dn)
        {
            if (string.IsNullOrEmpty(dn)) return dn;
            int eq = dn.IndexOf('=');
            if (eq < 0) return dn;
            var sb = new System.Text.StringBuilder();
            for (int i = eq + 1; i < dn.Length; i++)
            {
                char c = dn[i];
                if (c == '\\' && i + 1 < dn.Length)
                {
                    sb.Append(dn[i + 1]);
                    i++;
                }
                else if (c == ',')
                {
                    break;
                }
                else
                {
                    sb.Append(c);
                }
            }
            return sb.ToString().Trim();
        }

        private static string BaseDnToDomain(string baseDn)
        {
            if (string.IsNullOrEmpty(baseDn)) return string.Empty;
            var parts = new List<string>();
            foreach (string comp in baseDn.Split(','))
            {
                string t = comp.Trim();
                if (t.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                    parts.Add(t.Substring(3));
            }
            return string.Join(".", parts).ToUpperInvariant();
        }

        private static Dictionary<string, string> BuildDnSidIndex(
            Dictionary<string, List<object>> data)
        {
            var output = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string cat in new[] { "users", "computers", "groups" })
            {
                List<object> items;
                if (!data.TryGetValue(cat, out items) || items == null) continue;
                foreach (object item in items)
                {
                    var e = item as Dictionary<string, object>;
                    string dn  = GetText(e, "distinguishedname");
                    string sid = GetText(e, "objectsid");
                    if (!string.IsNullOrEmpty(dn) && !string.IsNullOrEmpty(sid))
                        output[dn] = sid;
                }
            }
            return output;
        }

        private static Dictionary<string, string> BuildDnTypeIndex(
            Dictionary<string, List<object>> data)
        {
            var output = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string[] cats  = { "users", "computers", "groups" };
            string[] types = { "User",  "Computer",  "Group"  };
            for (int i = 0; i < cats.Length; i++)
            {
                List<object> items;
                if (!data.TryGetValue(cats[i], out items) || items == null) continue;
                foreach (object item in items)
                {
                    string dn = GetText(item as Dictionary<string, object>, "distinguishedname");
                    if (!string.IsNullOrEmpty(dn)) output[dn] = types[i];
                }
            }
            return output;
        }

        private static Dictionary<string, string> BuildSidTypeIndex(
            Dictionary<string, List<object>> data)
        {
            var output = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string[] cats  = { "users", "computers", "groups" };
            string[] types = { "User",  "Computer",  "Group"  };
            for (int i = 0; i < cats.Length; i++)
            {
                List<object> items;
                if (!data.TryGetValue(cats[i], out items) || items == null) continue;
                foreach (object item in items)
                {
                    string sid = GetText(item as Dictionary<string, object>, "objectsid");
                    if (!string.IsNullOrEmpty(sid)) output[sid] = types[i];
                }
            }
            return output;
        }

        private static void CollectAllAcls(Dictionary<string, List<object>> aclMap,
            Dictionary<string, List<object>> data, EndpointPool pool, ReconConfig config,
            Dictionary<string, string> sidTypes)
        {
            // One connection per category — avoids O(n) bind events that Defender for Identity flags.
            foreach (string category in new[] { "users", "computers", "groups" })
            {
                List<object> items;
                if (!data.TryGetValue(category, out items) || items == null) continue;
                try
                {
                    using (LdapConnection connection = OpenBound(pool, config))
                    {
                        foreach (object item in items)
                        {
                            var entry = item as Dictionary<string, object>;
                            string dn = GetText(entry, "distinguishedname");
                            if (string.IsNullOrEmpty(dn)) continue;
                            try
                            {
                                Pace(config);
                                byte[] descriptor = ReadSecurityDescriptor(connection, dn, config);
                                var facts = new List<object>();
                                foreach (AclFact f in DangerousAclFacts(descriptor))
                                {
                                    if (IsExpectedAdministrativeSid(f.Sid)) continue;
                                    string principalType;
                                    if (!sidTypes.TryGetValue(f.Sid, out principalType))
                                        principalType = "Base";
                                    facts.Add(new Dictionary<string, object>
                                    {
                                        { "sid", f.Sid }, { "type", principalType },
                                        { "right", f.Right }, { "inherited", f.Inherited }
                                    });
                                }
                                if (facts.Count > 0) aclMap[dn] = facts;
                            }
                            catch (Exception) { }
                        }
                    }
                }
                catch (Exception) { }
            }
        }

        private static List<object> BhAces(string dn, Dictionary<string, List<object>> aclMap)
        {
            var result = new List<object>();
            if (aclMap == null || string.IsNullOrEmpty(dn)) return result;
            List<object> facts;
            if (!aclMap.TryGetValue(dn, out facts) || facts == null) return result;
            foreach (object item in facts)
            {
                var f = item as Dictionary<string, object>;
                if (f == null) continue;
                result.Add(new Dictionary<string, object>
                {
                    { "PrincipalSID", GetText(f, "sid") },
                    { "PrincipalType", GetText(f, "type") ?? "Base" },
                    { "RightName", GetText(f, "right") },
                    { "IsInherited", BoolTrue(f, "inherited") }
                });
            }
            return result;
        }

        // ── Quick mode ───────────────────────────────────────────────────────────────

        private static List<ReconFile> RunQuick(EndpointPool pool, string baseDn, ReconConfig config)
        {
            string domainName = BaseDnToDomain(baseDn);
            var findings = new List<object>();
            var privGroups = new List<object>();

            // 1. Domain policy: machine quota + password policy weaknesses
            try
            {
                using (LdapConnection connection = OpenBound(pool, config))
                {
                    var req = new SearchRequest(baseDn, DOMAIN_FILTER, SearchScope.Base,
                        new string[]
                        {
                            "minPwdLength", "lockoutThreshold", "pwdProperties",
                            "ms-DS-MachineAccountQuota"
                        });
                    Pace(config);
                    var resp = (SearchResponse)connection.SendRequest(req);
                    foreach (SearchResultEntry entry in resp.Entries)
                    {
                        long quota = AttributeLong(entry, "ms-DS-MachineAccountQuota");
                        if (quota > 0)
                            findings.Add(QuickFinding("medium", "machine-account-quota",
                                "Machine account quota is " + quota,
                                "Any authenticated user can join up to " + quota
                                + " machine(s). Enables NTLM relay and RBCD attacks.",
                                new List<string> { domainName }));
                        long minPwd = AttributeLong(entry, "minPwdLength");
                        if (minPwd < 14)
                            findings.Add(QuickFinding("high", "weak-password-length",
                                "Minimum password length is " + minPwd + " (below 14)",
                                "Short minimum length increases offline crack success rate.",
                                new List<string> { "Default domain policy" }));
                        long lockout = AttributeLong(entry, "lockoutThreshold");
                        if (lockout == 0)
                            findings.Add(QuickFinding("high", "no-account-lockout",
                                "Account lockout is disabled",
                                "No lockout enables unlimited password spraying against all accounts.",
                                new List<string> { "Default domain policy" }));
                    }
                }
            }
            catch (Exception) { }

            // 2. AS-REP roastable (preauth disabled)
            try
            {
                using (LdapConnection connection = OpenBound(pool, config))
                {
                    var entries = QueryEntries(connection, baseDn,
                        "(&(objectCategory=person)(objectClass=user)"
                        + "(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
                        AddAttributeNoise(new string[] { "sAMAccountName" }), config);
                    if (entries.Count > 0)
                    {
                        var accounts = new List<string>();
                        foreach (SearchResultEntry e in entries)
                            accounts.Add(AttributeString(e, "sAMAccountName") ?? e.DistinguishedName);
                        findings.Add(QuickFinding("high", "asrep-roastable",
                            "AS-REP roastable accounts: " + accounts.Count,
                            "No Kerberos pre-authentication required. Request a no-preauth TGT and crack the AS-REP hash offline.",
                            accounts));
                    }
                }
            }
            catch (Exception) { }

            // 3. Kerberoastable accounts (SPN set, enabled)
            try
            {
                using (LdapConnection connection = OpenBound(pool, config))
                {
                    var entries = QueryEntries(connection, baseDn,
                        "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)"
                        + "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
                        AddAttributeNoise(new string[] { "sAMAccountName" }), config);
                    if (entries.Count > 0)
                    {
                        var accounts = new List<string>();
                        foreach (SearchResultEntry e in entries)
                            accounts.Add(AttributeString(e, "sAMAccountName") ?? e.DistinguishedName);
                        findings.Add(QuickFinding("high", "kerberoastable",
                            "Kerberoastable accounts: " + accounts.Count,
                            "Service accounts with SPNs. Request a service ticket and crack the hash offline; prioritise accounts with old passwords.",
                            accounts));
                    }
                }
            }
            catch (Exception) { }

            // 4. Unconstrained delegation (excludes DCs: SERVER_TRUST_ACCOUNT = 0x2000)
            try
            {
                using (LdapConnection connection = OpenBound(pool, config))
                {
                    var entries = QueryEntries(connection, baseDn,
                        "(&(|(objectClass=user)(objectClass=computer))"
                        + "(userAccountControl:1.2.840.113556.1.4.803:=524288)"
                        + "(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))",
                        AddAttributeNoise(new string[] { "sAMAccountName" }), config);
                    if (entries.Count > 0)
                    {
                        var accounts = new List<string>();
                        foreach (SearchResultEntry e in entries)
                            accounts.Add(AttributeString(e, "sAMAccountName") ?? e.DistinguishedName);
                        findings.Add(QuickFinding("critical", "unconstrained-delegation",
                            "Unconstrained delegation principals: " + accounts.Count,
                            "Any Kerberos TGT passing through these principals can be extracted from memory. Coerce authentication from a privileged account to capture and reuse the TGT.",
                            accounts));
                    }
                }
            }
            catch (Exception) { }

            // 5. Privileged group membership (direct members only — fast)
            string[] highValueGroups =
            {
                "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
                "Account Operators", "Server Operators", "Backup Operators", "Print Operators",
                "DnsAdmins", "Group Policy Creator Owners"
            };
            try
            {
                using (LdapConnection connection = OpenBound(pool, config))
                {
                    foreach (string groupName in highValueGroups)
                    {
                        string escaped = EscapeFilter(groupName);
                        var req = new SearchRequest(baseDn,
                            "(&(objectClass=group)(sAMAccountName=" + escaped + "))",
                            SearchScope.Subtree,
                            AddAttributeNoise(new string[] { "member" }));
                        Pace(config);
                        var resp = (SearchResponse)connection.SendRequest(req);
                        foreach (SearchResultEntry groupEntry in resp.Entries)
                        {
                            var memberDns = AttributeList(groupEntry, "member");
                            if (memberDns.Count == 0) continue;

                            // Resolve each member DN via a base-scope read (natural LDAP pattern).
                            // Cap at 20 to bound query count on large groups.
                            var dnList = new List<string>();
                            foreach (object raw in memberDns)
                                dnList.Add(Convert.ToString(raw));

                            var samMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                            int resolveLimit = dnList.Count > 20 ? 20 : dnList.Count;
                            for (int mi = 0; mi < resolveLimit; mi++)
                            {
                                try
                                {
                                    var lookupReq = new SearchRequest(dnList[mi], "(objectClass=*)",
                                        SearchScope.Base,
                                        AddAttributeNoise(new string[] { "sAMAccountName" }));
                                    Pace(config);
                                    var lookupResp = (SearchResponse)connection.SendRequest(lookupReq);
                                    foreach (SearchResultEntry se in lookupResp.Entries)
                                    {
                                        string sam = AttributeString(se, "sAMAccountName");
                                        if (sam != null) samMap[se.DistinguishedName] = sam;
                                    }
                                }
                                catch (Exception) { }
                            }

                            var memberNames = new List<object>();
                            foreach (string memDn in dnList)
                            {
                                memberNames.Add(samMap.ContainsKey(memDn)
                                    ? samMap[memDn] : FirstDnValue(memDn));
                            }

                            privGroups.Add(new Dictionary<string, object>
                            {
                                { "group", groupName },
                                { "memberCount", memberNames.Count },
                                { "members", memberNames }
                            });
                        }
                    }
                }
            }
            catch (Exception) { }

            findings.Sort((left, right) =>
            {
                int l = QuickSeverityRank(GetText(left as Dictionary<string, object>, "severity"));
                int r = QuickSeverityRank(GetText(right as Dictionary<string, object>, "severity"));
                return r.CompareTo(l);
            });

            var output = new Dictionary<string, object>
            {
                { "domain", domainName },
                { "timestamp", DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture) },
                { "findingCount", findings.Count },
                { "findings", findings },
                { "privilegedGroups", privGroups }
            };
            return new List<ReconFile> { File(44, output) };
        }

        private static Dictionary<string, object> QuickFinding(string severity, string category,
            string title, string detail, IEnumerable<string> accounts)
        {
            var list = new List<object>();
            foreach (string a in accounts) list.Add(a);
            return new Dictionary<string, object>
            {
                { "severity", severity }, { "category", category },
                { "title", title }, { "detail", detail },
                { "count", list.Count }, { "accounts", list }
            };
        }

        private static int QuickSeverityRank(string severity)
        {
            if (severity == "critical") return 4;
            if (severity == "high") return 3;
            if (severity == "medium") return 2;
            if (severity == "low") return 1;
            return 0;
        }

        private static Dictionary<string, object> ResolvePrincipal(string dn,
            Dictionary<string, Dictionary<string, object>> index, Dictionary<string, string> kinds)
        {
            Dictionary<string, object> entry;
            string kind;
            if (!string.IsNullOrEmpty(dn) && index.TryGetValue(dn, out entry))
            {
                kinds.TryGetValue(dn, out kind);
                long flags;
                bool hasFlags = TryLong(entry, "useraccountcontrol", out flags);
                string accountName = GetText(entry, "samaccountname");
                bool isServiceAccount = string.Equals(kind, "user", StringComparison.OrdinalIgnoreCase)
                    && (AsList(GetValue(entry, "serviceprincipalname")).Count > 0
                        || (!string.IsNullOrEmpty(accountName) && accountName.EndsWith("$")));
                var principal = new Dictionary<string, object>
                {
                    { "type", isServiceAccount ? "service-account" : (kind ?? "unknown") },
                    { "samAccountName", accountName },
                    { "name", GetText(entry, "name") ?? GetText(entry, "cn") },
                    { "distinguishedName", dn },
                    { "passwordNeverExpires", hasFlags && (flags & 0x10000) != 0 },
                    { "passwordNotRequired", hasFlags && (flags & 0x20) != 0 },
                    { "preauthenticationRequired", !hasFlags || (flags & 0x400000) == 0 },
                    { "sensitiveAndCannotBeDelegated", hasFlags && (flags & 0x100000) != 0 },
                    { "adminCount", GetValue(entry, "admincount") }
                };
                if (hasFlags) principal["disabled"] = (flags & 0x2) != 0;
                return principal;
            }
            return new Dictionary<string, object>
            {
                { "type", "unresolved" }, { "distinguishedName", dn }
            };
        }

        private static void CollectEffectiveMembers(Dictionary<string, object> group,
            Dictionary<string, Dictionary<string, object>> index, Dictionary<string, string> kinds,
            HashSet<string> visitedGroups, HashSet<string> seenPrincipals, List<object> output,
            List<object> pathToTarget)
        {
            string groupDn = GetText(group, "distinguishedname");
            if (!string.IsNullOrEmpty(groupDn) && !visitedGroups.Add(groupDn)) return;
            foreach (object raw in AsList(GetValue(group, "member")))
            {
                string dn = Convert.ToString(raw);
                Dictionary<string, object> entry;
                string kind;
                if (!string.IsNullOrEmpty(dn) && index.TryGetValue(dn, out entry)
                    && kinds.TryGetValue(dn, out kind) && kind == "group")
                {
                    var nestedPath = new List<object>();
                    nestedPath.Add(GetText(entry, "samaccountname") ?? GetText(entry, "name") ?? dn);
                    nestedPath.AddRange(pathToTarget);
                    CollectEffectiveMembers(entry, index, kinds, visitedGroups, seenPrincipals,
                        output, nestedPath);
                }
                else if (seenPrincipals.Add(dn ?? string.Empty))
                {
                    Dictionary<string, object> principal = ResolvePrincipal(dn, index, kinds);
                    var accessPath = new List<object>
                    {
                        GetText(principal, "samAccountName")
                            ?? GetText(principal, "name") ?? dn
                    };
                    accessPath.AddRange(pathToTarget);
                    principal["accessPath"] = accessPath;
                    principal["membershipDepth"] = accessPath.Count - 1;
                    principal["membershipType"] = accessPath.Count == 2 ? "direct" : "nested";
                    output.Add(principal);
                }
            }
        }


        private static Dictionary<string, object> FirstObject(
            Dictionary<string, List<object>> data, string key)
        {
            List<object> items;
            return data.TryGetValue(key, out items) && items != null && items.Count > 0
                ? items[0] as Dictionary<string, object> : null;
        }

        private static object GetValue(Dictionary<string, object> entry, string key)
        {
            object value;
            return entry != null && entry.TryGetValue(key, out value) ? value : null;
        }

        private static string GetText(Dictionary<string, object> entry, string key)
        {
            object value = GetValue(entry, key);
            return value == null ? null : Convert.ToString(value);
        }

        private static bool TryLong(Dictionary<string, object> entry, string key, out long value)
        {
            object raw = GetValue(entry, key);
            return long.TryParse(raw == null ? null : Convert.ToString(raw), out value);
        }

        private static List<object> AsList(object value)
        {
            var list = value as List<object>;
            if (list != null) return list;
            return value == null ? new List<object>() : new List<object> { value };
        }

        private static Dictionary<string, object> EntryToObject(
            SearchResultEntry entry, string categoryKey, ReconConfig config)
        {
            var obj = new Dictionary<string, object>();
            try
            {
                foreach (var rawName in entry.Attributes.AttributeNames)
                {
                    string name = rawName as string;
                    if (string.IsNullOrEmpty(name))
                        continue;

                    DirectoryAttribute attribute = entry.Attributes[name];
                    object[] values = new object[attribute.Count];
                    for (int index = 0; index < attribute.Count; index++)
                        values[index] = attribute[index];
                    obj[name.ToLowerInvariant()] = NormalizeAttribute(name, values);
                }
            }
            catch (Exception)
            {
                // A single unreadable attribute should not drop the whole entry.
                obj["distinguishedname"] = entry.DistinguishedName;
            }
            AddDerivedFields(obj, categoryKey, config);
            return OrderEntry(obj);
        }

        private static void AddDerivedFields(
            Dictionary<string, object> entry, string categoryKey, ReconConfig config)
        {
            long userAccountControl = 0;
            if ((string.Equals(categoryKey, "users", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(categoryKey, "computers", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(categoryKey, "serviceaccounts", StringComparison.OrdinalIgnoreCase))
                && TryLong(entry, "useraccountcontrol", out userAccountControl))
                entry["disabled"] = (userAccountControl & 0x2) != 0;

            if (!string.Equals(categoryKey, "computers", StringComparison.OrdinalIgnoreCase))
                return;

            int ageDays;
            if (TryAgeDays(GetValue(entry, "lastlogontimestamp"), out ageDays))
            {
                entry["logonagedays"] = ageDays;
                entry["dormant"] = ageDays >= config.DormantDays;
            }
            else if (string.Equals(GetText(entry, "lastlogontimestamp"), "Never",
                StringComparison.OrdinalIgnoreCase))
                entry["dormant"] = true;

            if (TryAgeDays(GetValue(entry, "pwdlastset"), out ageDays))
            {
                entry["passwordagedays"] = ageDays;
                entry["stalemachinepassword"] = ageDays >= config.StalePasswordDays;
            }
            else if (string.Equals(GetText(entry, "pwdlastset"),
                "Password must change at next logon", StringComparison.OrdinalIgnoreCase)
                || string.Equals(GetText(entry, "pwdlastset"), "Never",
                    StringComparison.OrdinalIgnoreCase))
                entry["stalemachinepassword"] = true;

            bool unconstrained = (userAccountControl & 0x80000) != 0;
            bool protocolTransition = (userAccountControl & 0x1000000) != 0;
            List<object> services = AsList(GetValue(entry, "msds-allowedtodelegateto"));
            bool resourceBased = GetValue(entry,
                "msds-allowedtoactonbehalfofotheridentity") != null;
            entry["delegationtype"] = unconstrained ? "Unconstrained"
                : resourceBased ? "Resource-based constrained"
                : services.Count > 0 ? "Constrained" : "None";
            entry["delegationprotocol"] = unconstrained || resourceBased || services.Count > 0
                ? (protocolTransition ? "Kerberos with protocol transition" : "Kerberos only")
                : "None";
            entry["delegationservices"] = services;
        }

        private static bool TryAgeDays(object value, out int ageDays)
        {
            ageDays = 0;
            DateTime timestamp;
            if (value == null || !DateTime.TryParseExact(Convert.ToString(value),
                "yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out timestamp)) return false;
            double totalDays = (DateTime.UtcNow - timestamp).TotalDays;
            ageDays = totalDays <= 0 ? 0 : (int)Math.Floor(totalDays);
            return true;
        }

        private static Dictionary<string, object> OrderEntry(Dictionary<string, object> entry)
        {
            object nameValue;
            object cnValue;
            if (entry.TryGetValue("name", out nameValue)
                && entry.TryGetValue("cn", out cnValue)
                && string.Equals(Convert.ToString(nameValue), Convert.ToString(cnValue),
                    StringComparison.Ordinal))
                entry.Remove("cn");

            var ordered = new Dictionary<string, object>();
            var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string key in OUTPUT_FIELD_ORDER)
            {
                object value;
                if (entry.TryGetValue(key, out value))
                {
                    ordered[key] = value;
                    used.Add(key);
                }
            }
            var remaining = new List<string>();
            foreach (string key in entry.Keys)
                if (!used.Contains(key)) remaining.Add(key);
            remaining.Sort(StringComparer.OrdinalIgnoreCase);
            foreach (string key in remaining) ordered[key] = entry[key];
            return ordered;
        }

        private static object NormalizeAttribute(string name, object[] values)
        {
            if (values == null || values.Length == 0)
                return null;
            if (values.Length == 1)
                return NormalizeValue(name, values[0]);
            var list = new List<object>(values.Length);
            foreach (var value in values)
                list.Add(NormalizeValue(name, value));
            if (ShouldSortValues(name))
                list.Sort((left, right) => StringComparer.OrdinalIgnoreCase.Compare(
                    Convert.ToString(left), Convert.ToString(right)));
            return list;
        }

        private static bool ShouldSortValues(string name)
        {
            return string.Equals(name, "member", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, "memberOf", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, "servicePrincipalName", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, "proxyAddresses", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, "showInAddressBook", StringComparison.OrdinalIgnoreCase);
        }

        private static object NormalizeValue(string name, object value)
        {
            if (value == null)
                return null;
            if (value is SecurityIdentifier sid)
                return sid.ToString();
            string readableDate;
            if (TryReadableDate(name, value, out readableDate))
                return readableDate;
            if (value is long || value is int || value is bool)
                return value;
            if (value is string)
                return value;
            if (value is byte[] bytes)
            {
                if (string.Equals(name, "objectSid", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(name, "securityIdentifier", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(name, "sIDHistory", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(name, "ms-DS-CreatorSID", StringComparison.OrdinalIgnoreCase))
                {
                    try { return new SecurityIdentifier(bytes, 0).Value; }
                    catch (ArgumentException) { }
                }
                if (string.Equals(name, "objectGuid", StringComparison.OrdinalIgnoreCase)
                    && bytes.Length == 16)
                    return new Guid(bytes).ToString("D");
                return Convert.ToBase64String(bytes);
            }
            try
            {
                return value.ToString();
            }
            catch (Exception)
            {
                return value.GetType().Name;
            }
        }

        private static bool TryReadableDate(string name, object value, out string output)
        {
            output = null;
            if (FILE_TIME_ATTRIBUTES.Contains(name))
            {
                long raw;
                if (!long.TryParse(Convert.ToString(value), out raw)) return false;
                if (string.Equals(name, "accountexpires", StringComparison.OrdinalIgnoreCase)
                    && (raw == 0 || raw == long.MaxValue))
                {
                    output = "Never";
                    return true;
                }
                if (raw == 0)
                {
                    if (string.Equals(name, "pwdlastset", StringComparison.OrdinalIgnoreCase))
                        output = "Password must change at next logon";
                    else if (string.Equals(name, "lockouttime", StringComparison.OrdinalIgnoreCase))
                        output = "Not locked";
                    else
                        output = "Never";
                    return true;
                }
                try
                {
                    output = DateTime.FromFileTimeUtc(raw).ToString(
                        "yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
                    return true;
                }
                catch (ArgumentOutOfRangeException)
                {
                    return false;
                }
            }

            if (GENERALIZED_TIME_ATTRIBUTES.Contains(name) && value is string)
            {
                DateTime parsed;
                string[] formats =
                {
                    "yyyyMMddHHmmss'Z'", "yyyyMMddHHmmss.f'Z'",
                    "yyyyMMddHHmmss.ff'Z'", "yyyyMMddHHmmss.fff'Z'",
                    "yyyyMMddHHmmss.fffffff'Z'"
                };
                if (DateTime.TryParseExact(Convert.ToString(value), formats,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out parsed))
                {
                    output = parsed.ToString("yyyy-MM-dd HH:mm:ss 'UTC'",
                        CultureInfo.InvariantCulture);
                    return true;
                }
            }
            return false;
        }

        private sealed class AclFact
        {
            internal string Sid;
            internal string Right;
            internal bool Inherited;
        }

        /// <summary>Paged single-filter search returning raw entries, paced between pages.</summary>
        private static List<SearchResultEntry> QueryEntries(LdapConnection connection,
            string baseDn, string filter, string[] attributes, ReconConfig config)
        {
            var output = new List<SearchResultEntry>();
            var request = new SearchRequest(baseDn, filter, SearchScope.Subtree, attributes);
            int pageSize = config.PageSize > 0 ? config.PageSize : 500;
            var page = new PageResultRequestControl(pageSize);
            request.Controls.Add(page);
            do
            {
                Pace(config);
                var response = (SearchResponse)connection.SendRequest(request);
                if (response == null) break;
                foreach (SearchResultEntry entry in response.Entries)
                    output.Add(entry);
                page.Cookie = ResponseCookie(response);
            }
            while (page.Cookie != null && page.Cookie.Length > 0);
            return output;
        }

        private static string NormalizeSid(object value)
        {
            string text = Convert.ToString(value);
            if (string.IsNullOrEmpty(text)) return null;
            try { return new SecurityIdentifier(text).Value; }
            catch (Exception) { }
            // Binary SID attributes surface as base64 in normalized entries.
            try
            {
                byte[] raw = Convert.FromBase64String(text);
                return new SecurityIdentifier(raw, 0).Value;
            }
            catch (Exception) { return text; }
        }

        private static Dictionary<string, string> BuildSidNameIndex(
            Dictionary<string, List<object>> data)
        {
            var output = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string category in new string[] { "users", "groups", "computers" })
            {
                List<object> values;
                if (!data.TryGetValue(category, out values) || values == null) continue;
                foreach (object value in values)
                {
                    var entry = value as Dictionary<string, object>;
                    string sid = GetText(entry, "objectsid");
                    string name = GetText(entry, "samaccountname")
                        ?? GetText(entry, "name") ?? GetText(entry, "distinguishedname");
                    if (!string.IsNullOrEmpty(sid) && !string.IsNullOrEmpty(name))
                        output[sid] = name;
                }
            }
            return output;
        }

        private static byte[] ReadSecurityDescriptor(LdapConnection connection, string dn, ReconConfig config)
        {
            var request = new SearchRequest(dn, "(objectClass=*)", SearchScope.Base,
                new string[] { "nTSecurityDescriptor" });
            request.Controls.Add(new SecurityDescriptorFlagControl(SecurityMasks.Dacl));
            Pace(config);
            var response = (SearchResponse)connection.SendRequest(request);
            foreach (SearchResultEntry entry in response.Entries)
                return AttributeBytes(entry, "nTSecurityDescriptor");
            return null;
        }

        private static List<AclFact> DangerousAclFacts(byte[] descriptor)
        {
            var output = new List<AclFact>();
            if (descriptor == null || descriptor.Length == 0) return output;
            RawSecurityDescriptor security;
            try { security = new RawSecurityDescriptor(descriptor, 0); }
            catch (Exception) { return output; }
            if (security.DiscretionaryAcl == null) return output;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (GenericAce generic in security.DiscretionaryAcl)
            {
                var qualified = generic as QualifiedAce;
                var known = generic as KnownAce;
                if (qualified == null || known == null
                    || qualified.AceQualifier != AceQualifier.AccessAllowed
                    || known.SecurityIdentifier == null) continue;
                string sid = known.SecurityIdentifier.Value;
                int mask = known.AccessMask;
                bool inherited = (generic.AceFlags & AceFlags.Inherited) != 0;
                Guid objectType = Guid.Empty;
                var objectAce = generic as ObjectAce;
                if (objectAce != null
                    && (objectAce.ObjectAceFlags & ObjectAceFlags.ObjectAceTypePresent) != 0)
                    objectType = objectAce.ObjectAceType;
                AddAclMaskFact(output, seen, sid, inherited, mask, 0x10000000,
                    "GenericAll");
                AddAclMaskFact(output, seen, sid, inherited, mask, 0x40000000,
                    "GenericWrite");
                AddAclMaskFact(output, seen, sid, inherited, mask, 0x00040000,
                    "WriteDacl");
                AddAclMaskFact(output, seen, sid, inherited, mask, 0x00080000,
                    "WriteOwner");
                if ((mask & 0x20) != 0)
                    AddAclFact(output, seen, sid, inherited,
                        objectType == new Guid("bf9679c0-0de6-11d0-a285-00aa003049e2")
                            ? "AddMember" : "WriteProperty");
                if ((mask & 0x100) != 0)
                {
                    if (objectType == Guid.Empty)
                        AddAclFact(output, seen, sid, inherited, "AllExtendedRights");
                    else if (objectType == new Guid("00299570-246d-11d0-a768-00aa006e0529"))
                        AddAclFact(output, seen, sid, inherited, "ResetPassword");
                    else if (objectType == new Guid("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"))
                        AddAclFact(output, seen, sid, inherited,
                            "ReplicatingDirectoryChanges");
                    else if (objectType == new Guid("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"))
                        AddAclFact(output, seen, sid, inherited,
                            "ReplicatingDirectoryChangesAll");
                    else if (objectType == new Guid("89e95b76-444d-4c62-991a-0facbeda640c"))
                        AddAclFact(output, seen, sid, inherited,
                            "ReplicatingDirectoryChangesFilteredSet");
                }
            }
            return output;
        }

        private static void AddAclMaskFact(List<AclFact> output, HashSet<string> seen,
            string sid, bool inherited, int mask, int flag, string right)
        {
            if ((mask & flag) != 0) AddAclFact(output, seen, sid, inherited, right);
        }

        private static void AddAclFact(List<AclFact> output, HashSet<string> seen,
            string sid, bool inherited, string right)
        {
            string key = sid + "|" + right + "|" + inherited;
            if (seen.Add(key)) output.Add(new AclFact
            {
                Sid = sid, Right = right, Inherited = inherited
            });
        }

        private static string DescriptorOwner(byte[] descriptor)
        {
            if (descriptor == null || descriptor.Length == 0) return null;
            try
            {
                var security = new RawSecurityDescriptor(descriptor, 0);
                return security.Owner == null ? null : security.Owner.Value;
            }
            catch (Exception) { return null; }
        }

        private static bool IsExpectedAdministrativeSid(string sid)
        {
            if (string.IsNullOrEmpty(sid)) return true;
            return string.Equals(sid, "S-1-5-18", StringComparison.OrdinalIgnoreCase)
                || string.Equals(sid, "S-1-5-10", StringComparison.OrdinalIgnoreCase)
                || string.Equals(sid, "S-1-3-0", StringComparison.OrdinalIgnoreCase)
                || string.Equals(sid, "S-1-5-32-544", StringComparison.OrdinalIgnoreCase)
                || sid.EndsWith("-512", StringComparison.Ordinal)
                || sid.EndsWith("-518", StringComparison.Ordinal)
                || sid.EndsWith("-519", StringComparison.Ordinal);
        }

        private static string ResolveDirectorySid(LdapConnection connection, string baseDn,
            string sid, Dictionary<string, string> cache, ReconConfig config)
        {
            if (string.IsNullOrEmpty(sid)) return null;
            string value;
            if (cache.TryGetValue(sid, out value)) return value;
            if (string.Equals(sid, "S-1-5-18", StringComparison.OrdinalIgnoreCase))
                value = "SYSTEM";
            else if (string.Equals(sid, "S-1-5-32-544", StringComparison.OrdinalIgnoreCase))
                value = "BUILTIN\\Administrators";
            else
            {
                try
                {
                    var identifier = new SecurityIdentifier(sid);
                    byte[] bytes = new byte[identifier.BinaryLength];
                    identifier.GetBinaryForm(bytes, 0);
                    var filter = new StringBuilder("(objectSid=");
                    foreach (byte item in bytes) filter.Append('\\').Append(item.ToString("x2"));
                    filter.Append(')');
                    var request = new SearchRequest(baseDn, filter.ToString(),
                        SearchScope.Subtree, new string[] { "sAMAccountName", "name" });
                    Pace(config);
                    var response = (SearchResponse)connection.SendRequest(request);
                    value = sid;
                    foreach (SearchResultEntry entry in response.Entries)
                    {
                        value = AttributeString(entry, "sAMAccountName")
                            ?? AttributeString(entry, "name") ?? sid;
                        break;
                    }
                }
                catch (Exception) { value = sid; }
            }
            cache[sid] = value;
            return value;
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

        private static DirectoryAttribute SearchAttribute(SearchResultEntry entry, string name)
        {
            return entry == null ? null : entry.Attributes[name];
        }

        private static string AttributeString(SearchResultEntry entry, string name)
        {
            DirectoryAttribute attribute = SearchAttribute(entry, name);
            return attribute == null || attribute.Count == 0
                ? null : Convert.ToString(attribute[0]);
        }

        private static long AttributeLong(SearchResultEntry entry, string name)
        {
            long value;
            return long.TryParse(AttributeString(entry, name), out value) ? value : 0;
        }

        private static bool AttributeBool(SearchResultEntry entry, string name)
        {
            bool value;
            string text = AttributeString(entry, name);
            return bool.TryParse(text, out value) && value;
        }

        private static byte[] AttributeBytes(SearchResultEntry entry, string name)
        {
            DirectoryAttribute attribute = SearchAttribute(entry, name);
            return attribute == null || attribute.Count == 0 ? null : attribute[0] as byte[];
        }

        private static List<object> AttributeList(SearchResultEntry entry, string name)
        {
            var output = new List<object>();
            DirectoryAttribute attribute = SearchAttribute(entry, name);
            if (attribute == null) return output;
            foreach (object value in attribute)
                output.Add(value is byte[] b ? Encoding.UTF8.GetString(b) : Convert.ToString(value));
            output.Sort((left, right) => StringComparer.OrdinalIgnoreCase.Compare(
                Convert.ToString(left), Convert.ToString(right)));
            return output;
        }

        private static object NormalizeSingle(SearchResultEntry entry, string name)
        {
            DirectoryAttribute attribute = SearchAttribute(entry, name);
            return attribute == null || attribute.Count == 0
                ? null : NormalizeValue(name, attribute[0]);
        }

        private static long IntervalDays(SearchResultEntry entry, string name)
        {
            long value = AttributeLong(entry, name);
            return value == long.MinValue ? 0 : Math.Abs(value / 864000000000L);
        }

        private static long IntervalMinutes(SearchResultEntry entry, string name)
        {
            long value = AttributeLong(entry, name);
            return value == long.MinValue ? 0 : Math.Abs(value / 600000000L);
        }

        private static List<Endpoint> ResolveEndpoints(ReconConfig config)
        {
            if (config.Servers.Length > 0)
            {
                var endpoints = new List<Endpoint>(config.Servers.Length);
                foreach (string server in config.Servers)
                    endpoints.Add(ParseServer(server));
                return endpoints;
            }
            if (!string.IsNullOrEmpty(config.Server))
                return new List<Endpoint> { ParseServer(config.Server) };

            try
            {
                Domain domain;
                if (string.IsNullOrEmpty(config.Domain))
                {
                    domain = Domain.GetComputerDomain();
                }
                else
                {
                    DirectoryContext context = string.IsNullOrEmpty(config.BindUser)
                        ? new DirectoryContext(DirectoryContextType.Domain, config.Domain)
                        : new DirectoryContext(DirectoryContextType.Domain, config.Domain,
                            config.BindUser, config.BindPassword ?? string.Empty);
                    domain = Domain.GetDomain(context);
                }
                using (domain)
                using (DomainController controller = domain.FindDomainController())
                    return new List<Endpoint>
                    {
                        new Endpoint { Host = controller.Name, Port = -1, Tls = false }
                    };
            }
            catch (Exception error)
            {
                throw new InvalidOperationException(
                    "No domain controller was supplied and Windows DC Locator discovery failed. "
                    + "Specify 'server' or a reachable AD 'domain'.", error);
            }
        }

        /// <summary>
        /// Resolves the base DN from a reachable DC. When several DCs are configured,
        /// an unreachable first hop does not abort the run - the next endpoint is probed.
        /// </summary>
        private static string ResolveBaseDnAcrossPool(EndpointPool pool, ReconConfig config)
        {
            if (!string.IsNullOrEmpty(config.BaseDn))
                return config.BaseDn;
            Exception lastError = null;
            for (int attempt = 0; attempt < pool.Endpoints.Count; attempt++)
            {
                Pace(config);
                Endpoint endpoint = pool.Endpoints[attempt % pool.Endpoints.Count];
                using (LdapConnection connection = OpenConnection(endpoint.Host, endpoint.Port,
                    config.UseTls || endpoint.Tls, config.BindUser, config.BindPassword,
                    config.AuthMode))
                {
                    try
                    {
                        connection.Bind();
                        return ResolveBaseDn(config.BaseDn, endpoint.Host, connection);
                    }
                    catch (Exception error)
                    {
                        lastError = error;
                    }
                }
            }
            throw lastError ?? new Exception("No reachable domain controller was available.");
        }

        private static string ResolveBaseDn(string explicitDn, string host, LdapConnection connection)
        {
            if (!string.IsNullOrEmpty(explicitDn))
                return explicitDn;

            // Preferred: ask the directory itself (rootDSE) for its default naming context.
            try
            {
                var request = new SearchRequest("", "(objectClass=*)", SearchScope.Base, new string[] { "defaultNamingContext" });
                SearchResponse response = (SearchResponse)connection.SendRequest(request);
                if (response != null)
                {
                    foreach (SearchResultEntry entry in response.Entries)
                    {
                        DirectoryAttribute attribute = entry.Attributes["defaultNamingContext"];
                        if (attribute == null)
                            continue;
                        object[] values = attribute.GetValues(typeof(string));
                        if (values != null && values.Length > 0)
                        {
                            string dn = values[0] as string;
                            if (!string.IsNullOrEmpty(dn))
                                return dn;
                        }
                    }
                }
            }
            catch (Exception)
            {
                // Fall through to the derived base DN below.
            }

            string domainName = null;
            try
            {
                using (Domain domain = Domain.GetComputerDomain())
                    if (domain != null)
                        domainName = domain.Name;
            }
            catch (Exception)
            {
                domainName = null;
            }

            if (string.IsNullOrEmpty(domainName) && !string.IsNullOrEmpty(host))
                domainName = GuessDomainFromHost(host);

            if (string.IsNullOrEmpty(domainName))
                throw new Exception("Could not determine a base DN. Specify 'baseDn' or run from a domain-joined host.");

            return ToBaseDn(domainName);
        }

        private static string ToBaseDn(string fqdn)
        {
            var sb = new StringBuilder();
            var parts = fqdn.Split('.');
            for (int i = 0; i < parts.Length; i++)
            {
                if (i > 0)
                    sb.Append(",");
                sb.Append("DC=").Append(parts[i]);
            }
            return sb.ToString();
        }

        private static string GuessDomainFromHost(string host)
        {
            var parts = host.Split('.');
            if (parts.Length < 2)
                return null;
            // Drop the left-most label (e.g. "dc1.corp.com" -> "corp.com").
            var sb = new StringBuilder();
            for (int i = 1; i < parts.Length; i++)
            {
                if (i > 1)
                    sb.Append('.');
                sb.Append(parts[i]);
            }
            return sb.ToString();
        }

        private struct Endpoint
        {
            public string Host;
            public int Port;
            public bool Tls;
        }

        /// <summary>Parses "host", "host:port", "ldap://host:port" or "ldaps://host:port".</summary>
        private static Endpoint ParseServer(string server)
        {
            var endpoint = new Endpoint { Host = null, Port = -1, Tls = false };
            if (string.IsNullOrWhiteSpace(server))
                return endpoint;

            string value = server.Trim();
            if (value.StartsWith("ldaps://", StringComparison.OrdinalIgnoreCase))
            {
                endpoint.Tls = true;
                value = value.Substring(8);
            }
            else if (value.StartsWith("ldap://", StringComparison.OrdinalIgnoreCase))
            {
                value = value.Substring(7);
            }

            int slash = value.IndexOf('/');
            if (slash >= 0)
                value = value.Substring(0, slash);

            int colon = value.IndexOf(':');
            if (colon >= 0)
            {
                endpoint.Host = value.Substring(0, colon);
                int parsed;
                if (!int.TryParse(value.Substring(colon + 1), out parsed)
                    || parsed < 1 || parsed > 65535)
                    throw new ArgumentException("dcServer contains an invalid TCP port.", "dcServer");
                endpoint.Port = parsed;
            }
            else
            {
                endpoint.Host = value;
            }
            if (string.IsNullOrWhiteSpace(endpoint.Host))
                throw new ArgumentException("dcServer must contain an IPv4 address or FQDN.", "dcServer");
            return endpoint;
        }
    }
}
