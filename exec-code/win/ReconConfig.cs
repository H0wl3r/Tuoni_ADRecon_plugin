using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;

namespace AdreconCommandExecUnit
{
    /// <summary>
    /// Operator-supplied configuration decoded from the named-pipe startup frame.
    /// Field names are fixed by the Java plugin's JSON schema; unknown members are
    /// ignored by the serializer and missing members fall back to these defaults.
    /// </summary>
    [DataContract]
    internal class ReconConfig
    {
        [DataMember(Name = "operation")]
        public string Operation { get; set; }

        [DataMember(Name = "target")]
        public string Target { get; set; }

        [DataMember(Name = "minimal")]
        public bool Minimal { get; set; }

        [DataMember(Name = "includeRaw")]
        public bool IncludeRaw { get; set; }

        [DataMember(Name = "quick")]
        public bool Quick { get; set; }

        [DataMember(Name = "acls")]
        public bool Acls { get; set; }

        [DataMember(Name = "bloodhound")]
        public bool Bloodhound { get; set; }

        [DataMember(Name = "dcServer")]
        public string Server { get; set; }

        [DataMember(Name = "servers")]
        public string[] Servers { get; set; }

        [DataMember(Name = "domain")]
        public string Domain { get; set; }

        [DataMember(Name = "baseDn")]
        public string BaseDn { get; set; }

        [DataMember(Name = "group")]
        public string Group { get; set; }

        [DataMember(Name = "user")]
        public string User { get; set; }

        [DataMember(Name = "useTls")]
        public bool UseTls { get; set; }

        [DataMember(Name = "pageSize")]
        public int PageSize { get; set; }

        [DataMember(Name = "maxResults")]
        public int? MaxResults { get; set; }

        [DataMember(Name = "adUser")]
        public string BindUser { get; set; }

        [DataMember(Name = "adPassword")]
        public string BindPassword { get; set; }

        [DataMember(Name = "hosts")]
        public string[] Hosts { get; set; }

        [DataMember(Name = "users")]
        public string[] Users { get; set; }

        [DataMember(Name = "groups")]
        public string[] Groups { get; set; }

        [DataMember(Name = "delayMs")]
        public int DelayMs { get; set; }

        [DataMember(Name = "jitterMs")]
        public int JitterMs { get; set; }

        [DataMember(Name = "authMode")]
        public string AuthMode { get; set; }

        [DataMember(Name = "dormantDays")]
        public int DormantDays { get; set; }

        [DataMember(Name = "stalePasswordDays")]
        public int StalePasswordDays { get; set; }

        public static ReconConfig Decode(byte[] json)
        {
            if (json == null || json.Length == 0)
            {
                return new ReconConfig
                {
                    Operation = "audit", Target = "all", PageSize = 500,
                    Minimal = true, DelayMs = 100,
                    DormantDays = 90, StalePasswordDays = 60
                };
            }

            ReconConfig config;
            using (var stream = new MemoryStream(json))
            {
                var serializer = new DataContractJsonSerializer(typeof(ReconConfig));
                object deserialized = serializer.ReadObject(stream);
                config = (deserialized as ReconConfig) ?? new ReconConfig();
            }
            config.Normalize();
            return config;
        }

        [OnDeserializing]
        private void SetDefaults(StreamingContext context)
        {
            Target = "all";
            Operation = "audit";
            PageSize = 500;
            Minimal = true;
            IncludeRaw = false;
            DelayMs = 100;
            JitterMs = 250;
            AuthMode = "negotiate";
            DormantDays = 90;
            StalePasswordDays = 60;
        }

        public void Normalize()
        {
            if (string.IsNullOrWhiteSpace(Target))
                Target = "all";
            Target = Target.Trim().ToLowerInvariant();

            if (string.IsNullOrWhiteSpace(Operation))
                Operation = "full";
            Operation = Operation.Trim().ToLowerInvariant();
            // Accept legacy "audit" value and normalise to "full".
            if (Operation == "audit") Operation = "full";
            if (Operation != "full" && Operation != "inventory" && Operation != "sessions")
                throw new ArgumentException("Unknown operation: " + Operation);

            if (PageSize <= 0)
                PageSize = 500;

            if (string.IsNullOrWhiteSpace(Server))
                Server = null;
            if (string.IsNullOrWhiteSpace(Domain))
                Domain = null;
            if (Servers == null)
                Servers = new string[0];
            for (int index = 0; index < Servers.Length; index++)
            {
                if (Servers[index] != null)
                    Servers[index] = Servers[index].Trim();
            }
            Servers = Array.FindAll(Servers, item => !string.IsNullOrEmpty(item));
            if (Servers.Length > 0 && Server != null)
                throw new ArgumentException("Specify either server or servers, not both.");
            if (Servers.Length > 0 && Domain != null)
                throw new ArgumentException("Specify either domain or servers, not both.");
            if (Server != null && Domain != null)
                throw new ArgumentException("Specify either server or domain, not both.");
            if (JitterMs < 0 || JitterMs > 60000)
                throw new ArgumentException("jitterMs must be between 0 and 60000.");
            if (string.IsNullOrWhiteSpace(AuthMode))
                AuthMode = "negotiate";
            AuthMode = AuthMode.Trim().ToLowerInvariant();
            if (AuthMode != "negotiate" && AuthMode != "kerberos")
                throw new ArgumentException("authMode must be 'negotiate' or 'kerberos'.");
            if (string.IsNullOrWhiteSpace(BaseDn))
                BaseDn = null;
            if (string.IsNullOrWhiteSpace(BindUser))
                BindUser = null;
            if (DelayMs < 0 || DelayMs > 60000)
                throw new ArgumentException("delayMs must be between 0 and 60000.");
            if (DormantDays <= 0 || DormantDays > 36500)
                throw new ArgumentException("dormantDays must be between 1 and 36500.");
            if (StalePasswordDays <= 0 || StalePasswordDays > 36500)
                throw new ArgumentException("stalePasswordDays must be between 1 and 36500.");
            Hosts = Clean(Hosts);
            Users = Clean(Users);
            Groups = Clean(Groups);
        }

        private static string[] Clean(string[] values)
        {
            if (values == null) return new string[0];
            var output = new System.Collections.Generic.List<string>();
            foreach (string value in values)
                if (!string.IsNullOrWhiteSpace(value)) output.Add(value.Trim());
            return output.ToArray();
        }
    }
}
