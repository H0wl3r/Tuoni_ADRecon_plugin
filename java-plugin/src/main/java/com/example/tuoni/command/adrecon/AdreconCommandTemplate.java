package com.example.tuoni.command.adrecon;

import com.shelldot.tuoni.plugin.sdk.command.Command;
import com.shelldot.tuoni.plugin.sdk.command.CommandContext;
import com.shelldot.tuoni.plugin.sdk.command.CommandTemplate;
import com.shelldot.tuoni.plugin.sdk.command.ExecUnitType;
import com.shelldot.tuoni.plugin.sdk.common.AgentInfo;
import com.shelldot.tuoni.plugin.sdk.common.AgentType;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.ConfigurationSchema;
import com.shelldot.tuoni.plugin.sdk.common.configuration.JsonConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.MultipartConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.NamedConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.InitializationException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.ValidationException;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class AdreconCommandTemplate implements CommandTemplate {

  enum CommandKind {
    AUDIT("ADRecon", "full", null),
    USERS("ADRecon-Users", "inventory", "users"),
    GROUPS("ADRecon-Groups", "inventory", "groups"),
    COMPUTERS("ADRecon-Computers", "inventory", "computers"),
    DOMAIN("ADRecon-Domain", "inventory", "domain"),
    TRUSTS("ADRecon-Trusts", "inventory", "trusts"),
    SERVICE_ACCOUNTS("ADRecon-ServiceAccounts", "inventory", "serviceaccounts"),
    PASSWORD_POLICIES("ADRecon-PasswordPolicies", "inventory", "passwordpolicies"),
    GPOS("ADRecon-GPOs", "inventory", "gpos"),
    SESSIONS("ADRecon-Sessions", "sessions", null);

    final String commandName;
    final String operation;
    final String target;

    CommandKind(String commandName, String operation, String target) {
      this.commandName = commandName;
      this.operation = operation;
      this.target = target;
    }
  }

  private static final Set<String> CONNECTION_KEYS = Set.of("dcServer");
  private static final Set<String> SESSION_KEYS =
      Set.of("hosts", "users", "groups", "delayMs", "adUser", "adPassword");
  private final CommandKind kind;

  public AdreconCommandTemplate() {
    this(CommandKind.AUDIT);
  }

  AdreconCommandTemplate(CommandKind kind) {
    this.kind = kind;
  }

  @Override
  public Set<ExecUnitType> getSupportedExecUnitTypes() {
    return Set.of(ExecUnitType.DOTNET_DLL, ExecUnitType.DOTNET_EXE);
  }

  @Override
  public String getName() {
    return kind.commandName;
  }

  @Override
  public String getDescription() {
    return switch (kind) {
      case AUDIT -> "Full Active Directory LDAP enumeration producing BloodHound-compatible output (--quick for a fast high-value findings summary, --acls to include DACL data in the BloodHound files).";
      case USERS -> "Export Active Directory user information over LDAP, or resolve one named user to their full record.";
      case GROUPS -> "Export Active Directory group membership over LDAP, or resolve one named group to its full nested membership.";
      case COMPUTERS -> "Export Active Directory computer information over LDAP.";
      case DOMAIN -> "Export Active Directory domain configuration and policy information over LDAP.";
      case TRUSTS -> "Export Active Directory trust information over LDAP.";
      case SERVICE_ACCOUNTS -> "Audit LDAP service accounts and SPNs without requesting service tickets.";
      case PASSWORD_POLICIES -> "Audit default and fine-grained Active Directory password policies.";
      case GPOS -> "Audit LDAP GPO metadata, links, ownership and dangerous write access.";
      case SESSIONS -> "Enumerate console and RDP sessions across all domain hosts by default, or an explicitly scoped hosts list, with optional user or group filters. For full coverage across the domain, run as local administrator on each target host or grant Remote Service Logon (SeRemoteInteractivePrivilege) via policy; hosts the account cannot enumerate are marked denied and return no session rows.";
    };
  }

  @Override
  public List<NamedConfiguration> getExampleConfigurations() {
    if (kind == CommandKind.AUDIT) {
      return List.of(
          named("full run — inventory JSON + summary", "{}"),
          named("quick scan — high-value findings only", "{\"quick\":true}"),
          named("BloodHound output — single zip for import", "{\"bloodhound\":true}"),
          named("BloodHound output with ACL data", "{\"bloodhound\":true,\"acls\":true}"),
          named("explicit LDAPS server", "{\"dcServer\":\"ldaps://<dc-host>\"}"));
    }
    if (kind == CommandKind.SESSIONS) {
      return List.of(
          named("all domain hosts (default)", "{}"),
          named("scope to specific hosts", "{\"hosts\":[\"<hostname>\"]}"),
          named("filter by group sessions", "{\"groups\":[\"<group-name>\"]}"),
          named("bind as a different AD account", "{\"hosts\":[\"<hostname>\"],\"adUser\":\"<ad-user>\",\"adPassword\":\"<ad-password>\"}"));
    }
    if (kind == CommandKind.GROUPS) {
      return List.of(
          named("automatic DC discovery", "{}"),
          named("resolve one group's members", "{\"group\":\"<group-name>\"}"));
    }
    if (kind == CommandKind.USERS) {
      return List.of(
          named("automatic DC discovery", "{}"),
          named("resolve one user's record", "{\"user\":\"<sAMAccountName>\"}"));
    }
    return List.of(
        named("automatic DC discovery", "{}"),
        named("explicit LDAPS server", "{\"dcServer\":\"ldaps://<dc-host>\"}"));
  }

  private static NamedConfiguration named(String label, String json) {
    JsonConfiguration configuration = () -> json;
    return new NamedConfiguration(label, configuration);
  }

  @Override
  public ConfigurationSchema getConfigurationSchema() {
    return new AdreconCommandConfigurationSchema(kind);
  }

  @Override
  public boolean canSendToAgent(AgentInfo agentInfo) {
    return agentInfo != null && agentInfo.getType() == AgentType.SHELLCODE_AGENT
        && !AdreconCommand.supportedTypes(agentInfo.getLatestMetadata()).isEmpty();
  }

  @Override
  public void validateConfiguration(Configuration configuration, AgentInfo agentInfo)
      throws ValidationException {
    Map<?, ?> values = parseObject(configuration);
    Set<String> allowed = new HashSet<>(CONNECTION_KEYS);
    if (kind == CommandKind.AUDIT) { allowed.add("quick"); allowed.add("acls"); allowed.add("bloodhound"); }
    if (kind == CommandKind.USERS || kind == CommandKind.GROUPS
        || kind == CommandKind.COMPUTERS) allowed.add("minimal");
    if (kind == CommandKind.GROUPS) allowed.add("group");
    if (kind == CommandKind.USERS) allowed.add("user");
    if (kind == CommandKind.SESSIONS) allowed.addAll(SESSION_KEYS);

    for (Map.Entry<?, ?> entry : values.entrySet()) {
      String key = String.valueOf(entry.getKey());
      if (!allowed.contains(key))
        throw new ValidationException("Unknown configuration field for " + getName() + ": '" + key + "'.");
      Object value = entry.getValue();
      switch (key) {
        case "dcServer", "adUser", "adPassword", "group", "user" -> requireNonBlankString(key, value);
        case "minimal", "quick", "acls", "bloodhound" -> requireBoolean(key, value);
        case "delayMs" -> requireIntInRange(key, value, 0, 60000);
        case "hosts", "users", "groups" -> requireStringList(key, value);
        default -> { }
      }
    }
    if (values.containsKey("adPassword") && !values.containsKey("adUser"))
      throw new ValidationException("Field 'adPassword' requires 'adUser'.");
  }

  private Map<?, ?> parseObject(Configuration configuration) throws ValidationException {
    JsonConfiguration json;
    if (configuration instanceof JsonConfiguration value) {
      json = value;
    } else if (configuration instanceof MultipartConfiguration multipart) {
      if (!multipart.files().isEmpty())
        throw new ValidationException(getName() + " does not accept file uploads.");
      json = multipart.jsonConfiguration();
    } else {
      json = null;
    }
    String text = json == null ? null : json.toJSON();
    if (text == null || text.isBlank())
      throw new ValidationException("Expected a JSON object configuration for " + getName() + ".");
    Object parsed;
    try {
      parsed = AdreconJson.parse(text);
    } catch (RuntimeException error) {
      throw new ValidationException("Configuration is not valid JSON: " + error.getMessage(), error);
    }
    if (!(parsed instanceof Map<?, ?> object))
      throw new ValidationException("Configuration must be a JSON object.");
    return object;
  }

  private static void requireNonBlankString(String key, Object value) throws ValidationException {
    if (!(value instanceof String text) || text.isBlank())
      throw new ValidationException("Field '" + key + "' must be a non-blank string.");
  }

  private static void requireBoolean(String key, Object value) throws ValidationException {
    if (!(value instanceof Boolean))
      throw new ValidationException("Field '" + key + "' must be a boolean.");
  }

  private static void requireIntInRange(String key, Object value, int minimum, int maximum)
      throws ValidationException {
    if (!(value instanceof Long number) || number < minimum || number > maximum)
      throw new ValidationException("Field '" + key + "' must be an integer between "
          + minimum + " and " + maximum + ".");
  }

  private static void requireStringList(String key, Object value) throws ValidationException {
    if (!(value instanceof List<?> list))
      throw new ValidationException("Field '" + key + "' must be an array of strings.");
    for (Object item : list)
      if (!(item instanceof String text) || text.isBlank())
        throw new ValidationException("Every value in '" + key + "' must be a non-blank string.");
  }

  @Override
  public Command createCommand(int commandId, AgentInfo agentInfo, Configuration configuration,
      CommandContext commandContext) throws ValidationException, InitializationException {
    validateConfiguration(configuration, agentInfo);
    return new AdreconCommand(commandId, agentInfo, configuration, commandContext, kind);
  }
}
