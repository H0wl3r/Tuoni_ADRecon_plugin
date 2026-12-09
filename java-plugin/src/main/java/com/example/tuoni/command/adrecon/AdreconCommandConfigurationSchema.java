package com.example.tuoni.command.adrecon;

import com.shelldot.tuoni.plugin.sdk.common.configuration.ConfigurationSchema;
import java.util.List;

public record AdreconCommandConfigurationSchema(AdreconCommandTemplate.CommandKind kind)
    implements ConfigurationSchema {

  @Override
  public String jsonSchema() {
    if (kind == AdreconCommandTemplate.CommandKind.SESSIONS) return sessionSchema();
    boolean rawInventory = switch (kind) {
      case USERS, GROUPS, COMPUTERS -> true;
      default -> false;
    };
    String minimal = rawInventory
        ? ",\n    \"minimal\": {\"type\":\"boolean\",\"default\":true,\"description\":\"Return the focused attribute set; false requests all readable LDAP attributes.\"}"
        : "";
    String group = kind == AdreconCommandTemplate.CommandKind.GROUPS
        ? ",\n    \"group\": {\"type\":\"string\",\"minLength\":1,\"description\":\"Resolve a single named group to its full nested membership instead of dumping every group in the forest.\"}"
        : "";
    String user = kind == AdreconCommandTemplate.CommandKind.USERS
        ? ",\n    \"user\": {\"type\":\"string\",\"minLength\":1,\"description\":\"Resolve a single named user to their full record instead of dumping every account in the forest.\"}"
        : "";
    String audit = kind == AdreconCommandTemplate.CommandKind.AUDIT
        ? ",\n    \"quick\":{\"type\":\"boolean\",\"default\":false,\"description\":\"Run a fast targeted scan returning only high-value findings (kerberoastable, AS-REP, unconstrained delegation, privileged group membership, weak policy). Skips full enumeration.\"},\n    \"bloodhound\":{\"type\":\"boolean\",\"default\":false,\"description\":\"Produce a BloodHound.zip containing BloodHound CE-compatible JSON files (users, computers, groups, domains). Without this flag the command outputs the original inventory JSON files.\"},\n    \"acls\":{\"type\":\"boolean\",\"default\":false,\"description\":\"Collect DACL entries (nTSecurityDescriptor) for all users, computers and groups and embed them in the BloodHound output (requires --bloodhound). Increases LDAP request volume significantly and may trigger LDAP monitoring.\"}"
        : "";
    return """
        {
          "$schema":"https://json-schema.org/draft/2020-12/schema",
          "title":"%s configuration",
          "type":"object",
          "additionalProperties":false,
          "properties":{
            "dcServer":{"type":"string","description":"Explicit domain controller host, or an ldap:// / ldaps:// endpoint (prefix ldaps:// to force TLS). Omit for automatic DC Locator discovery."}%s%s%s%s
          }
        }
        """.formatted(kind.commandName, minimal, group, user, audit);
  }

  private String sessionSchema() {
    return """
        {
          "$schema":"https://json-schema.org/draft/2020-12/schema",
          "title":"ADRecon-Sessions configuration",
          "description":"Sequentially query Windows Terminal Services for console and RDP sessions across all domain hosts by default, or an explicitly scoped hosts list. Optionally filter by user or group.",
          "type":"object",
          "additionalProperties":false,
          "properties":{
            "hosts":{"type":"array","minItems":1,"uniqueItems":true,"items":{"type":"string","minLength":1},"description":"Optional. DNS or NetBIOS host names to query. Omit to scan all domain hosts discovered from AD."},
            "users":{"type":"array","uniqueItems":true,"items":{"type":"string","minLength":1},"description":"Only retain matching sAMAccountName values."},
            "groups":{"type":"array","uniqueItems":true,"items":{"type":"string","minLength":1},"description":"Resolve nested AD group members and retain matching sessions."},
            "delayMs":{"type":"integer","minimum":0,"maximum":60000,"default":100,"description":"Delay between sequential host queries."},
            "adUser":{"type":"string","description":"Active Directory account to bind with for WTS/SMB session enumeration. Set only if different from the agent's current Windows identity; omit to use the current identity."},
            "adPassword":{"type":"string","description":"Password for adUser."},
            "dcServer":{"type":"string","description":"Explicit domain controller host, or an ldap:// / ldaps:// endpoint (prefix ldaps:// to force TLS). Omit for automatic DC Locator discovery."}
          }
        }
        """;
  }

  @Override
  public List<FileSchema> fileSchemas() {
    return List.of();
  }
}
