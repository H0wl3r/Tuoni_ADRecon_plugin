package com.example.tuoni.command.adrecon;

import com.shelldot.tuoni.plugin.sdk.command.ExecUnit;
import com.shelldot.tuoni.plugin.sdk.command.ExecUnitType;
import com.shelldot.tuoni.plugin.sdk.common.*;
import com.shelldot.tuoni.plugin.sdk.common.configuration.JsonConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.ValidationException;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

/** Validates the focused ADRecon command family and injected native operation contract. */
public final class AdreconConfigCheck {
  public static void main(String[] args) throws Exception {
    AdreconCommandPlugin plugin = new AdreconCommandPlugin();
    List<?> templates = plugin.getCommandTemplates();
    require(templates.size() == 10, "Ten command templates");
    require(templates.stream().map(value -> ((AdreconCommandTemplate) value).getName()).toList()
        .equals(List.of("ADRecon", "ADRecon-Users", "ADRecon-Groups", "ADRecon-Computers",
            "ADRecon-Domain", "ADRecon-Trusts", "ADRecon-ServiceAccounts",
            "ADRecon-PasswordPolicies", "ADRecon-GPOs", "ADRecon-Sessions")), "Command names");

    AdreconCommandTemplate audit = template(AdreconCommandTemplate.CommandKind.AUDIT);
    accept(audit, "{}");
    accept(audit, "{\"dcServer\":\"ldaps://dc01.example\"}");
    reject(audit, "{\"domain\":\"corp.example\"}", "domain removed");
    reject(audit, "{\"pageSize\":500}", "pageSize removed");
    reject(audit, "{\"maxResults\":100}", "maxResults removed");
    reject(audit, "{\"jitterMs\":500}", "jitterMs removed");
    reject(audit, "{\"authMode\":\"kerberos\"}", "authMode removed");
    reject(audit, "{\"adUser\":\"svc\"}", "bind credentials are session-only");
    reject(audit, "{\"target\":\"users\"}", "audit target override");
    reject(audit, "{\"servers\":[\"dc01.example\"],\"dcServer\":\"dc02.example\"}", "servers removed");
    reject(audit, "{\"baseDn\":\"dc=corp,dc=example\"}", "baseDn removed");

    for (AdreconCommandTemplate.CommandKind kind : List.of(
        AdreconCommandTemplate.CommandKind.USERS, AdreconCommandTemplate.CommandKind.GROUPS,
        AdreconCommandTemplate.CommandKind.COMPUTERS, AdreconCommandTemplate.CommandKind.DOMAIN,
        AdreconCommandTemplate.CommandKind.TRUSTS)) {
      AdreconCommandTemplate inventory = template(kind);
      accept(inventory, "{}");
      accept(inventory, "{\"dcServer\":\"dc01.example\"}");
      reject(inventory, "{\"maxResults\":100}", "maxResults removed");
      reject(inventory, "{\"adUser\":\"svc\"}", "bind credentials are session-only");
      reject(inventory, "{\"target\":\"all\"}", "fixed inventory target");
    }
    for (AdreconCommandTemplate.CommandKind kind : List.of(
        AdreconCommandTemplate.CommandKind.USERS, AdreconCommandTemplate.CommandKind.GROUPS,
        AdreconCommandTemplate.CommandKind.COMPUTERS)) {
      accept(template(kind), "{\"minimal\":false}");
    }
    for (AdreconCommandTemplate.CommandKind kind : List.of(
        AdreconCommandTemplate.CommandKind.DOMAIN, AdreconCommandTemplate.CommandKind.TRUSTS)) {
      reject(template(kind), "{\"minimal\":false}", "minimal not applicable to domain/trusts");
    }
    for (AdreconCommandTemplate.CommandKind kind : List.of(
        AdreconCommandTemplate.CommandKind.SERVICE_ACCOUNTS,
        AdreconCommandTemplate.CommandKind.PASSWORD_POLICIES,
        AdreconCommandTemplate.CommandKind.GPOS)) {
      AdreconCommandTemplate focused = template(kind);
      accept(focused, "{}");
      reject(focused, "{\"minimal\":false}", "raw mode on focused audit command");
      reject(focused, "{\"target\":\"all\"}", "fixed focused target");
    }

    AdreconCommandTemplate computers =
        template(AdreconCommandTemplate.CommandKind.COMPUTERS);
    reject(computers, "{\"dormantDays\":120}", "dormant threshold hardwired");
    reject(computers, "{\"stalePasswordDays\":45}", "stale password threshold hardwired");

    AdreconCommandTemplate users = template(AdreconCommandTemplate.CommandKind.USERS);
    accept(users, "{\"user\":\"jdoe\"}");
    accept(users, "{\"minimal\":false,\"user\":\"jdoe\"}");
    reject(users, "{\"user\":\"\"}", "blank user name");
    reject(template(AdreconCommandTemplate.CommandKind.GROUPS),
        "{\"user\":\"jdoe\"}", "user parameter on groups");
    reject(template(AdreconCommandTemplate.CommandKind.SERVICE_ACCOUNTS),
        "{\"user\":\"jdoe\"}", "user parameter on service accounts");

    AdreconCommandTemplate groups = template(AdreconCommandTemplate.CommandKind.GROUPS);
    accept(groups, "{\"group\":\"Domain Admins\"}");
    accept(groups, "{\"minimal\":false,\"group\":\"Domain Admins\"}");
    reject(groups, "{\"group\":\"\"}", "blank group name");
    reject(template(AdreconCommandTemplate.CommandKind.USERS),
        "{\"group\":\"Domain Admins\"}", "group parameter on users");
    reject(template(AdreconCommandTemplate.CommandKind.SERVICE_ACCOUNTS),
        "{\"group\":\"Domain Admins\"}", "group parameter on service accounts");

    AdreconCommandTemplate sessions = template(AdreconCommandTemplate.CommandKind.SESSIONS);
    accept(sessions, "{}");
    accept(sessions, "{\"hosts\":[\"PC01\",\"SRV01\"]}");
    accept(sessions, "{\"hosts\":[]}");
    accept(sessions, "{\"hosts\":[\"PC01\"],\"users\":[\"alice\"],\"groups\":[\"Domain Admins\"]}");
    accept(sessions, "{\"groups\":[\"Domain Admins\"]}");
    reject(sessions, "{\"allDomainHosts\":true}", "allDomainHosts removed");
    reject(sessions, "{\"maxHosts\":25}", "maxHosts removed");
    reject(sessions, "{\"computers\":[\"PC01\"]}", "computers parameter renamed hosts");
    accept(sessions,
        "{\"hosts\":[\"PC01\"],\"adUser\":\"svcadmin\",\"adPassword\":\"P@ss\",\"dcServer\":\"ldaps://dc01.example\"}");
    reject(sessions, "{\"hosts\":[\"PC01\"],\"adPassword\":\"P@ss\"}", "adPassword without adUser");

    require(configuration(audit, "{}").equals("{\"operation\":\"full\"}"), "Audit operation injection");
    require(configuration(template(AdreconCommandTemplate.CommandKind.COMPUTERS), "{}").equals(
        "{\"operation\":\"inventory\",\"target\":\"computers\"}"), "Computer target injection");
    require(configuration(users, "{\"user\":\"jdoe\"}").equals(
        "{\"operation\":\"inventory\",\"target\":\"users\",\"user\":\"jdoe\"}"),
        "User search injection");
    require(configuration(template(AdreconCommandTemplate.CommandKind.SERVICE_ACCOUNTS), "{}").equals(
        "{\"operation\":\"inventory\",\"target\":\"serviceaccounts\"}"),
        "Service-account target injection");
    require(configuration(groups, "{\"group\":\"Domain Admins\"}").equals(
        "{\"operation\":\"inventory\",\"target\":\"groups\",\"group\":\"Domain Admins\"}"),
        "Group search injection");
    require(configuration(sessions, "{\"hosts\":[\"PC01\"]}").equals(
        "{\"operation\":\"sessions\",\"hosts\":[\"PC01\"]}"), "Session hosts injection");

    System.out.println("ADRecon command family configuration and native operation bytes verified.");
  }

  private static AdreconCommandTemplate template(AdreconCommandTemplate.CommandKind kind) {
    return new AdreconCommandTemplate(kind);
  }

  private static String configuration(AdreconCommandTemplate template, String json) throws Exception {
    var agent = agent();
    AdreconCommand command = (AdreconCommand) template.createCommand(1, agent, json(json), null);
    ExecUnit unit = command.generateExecUnit(ExecUnitType.DOTNET_EXE, "pipe");
    ByteBuffer bytes = unit.configuration().slice();
    byte[] value = new byte[bytes.remaining()];
    bytes.get(value);
    return new String(value, StandardCharsets.UTF_8);
  }

  private static void accept(AdreconCommandTemplate template, String value) {
    try { template.validateConfiguration(json(value), null); }
    catch (ValidationException error) { throw new AssertionError("Expected acceptance: " + value, error); }
  }

  private static void reject(AdreconCommandTemplate template, String value, String reason) {
    try {
      template.validateConfiguration(json(value), null);
      throw new AssertionError("Expected rejection of " + reason);
    } catch (ValidationException expected) { }
  }

  private static JsonConfiguration json(String value) { return () -> value; }

  private static AgentInfo agent() {
    AgentMetadata metadata = AgentMetadata.builder(new java.util.UUID(0L, 1L))
        .os(OperatingSystem.WINDOWS).processArch(Architecture.X64).build();
    return (AgentInfo) Proxy.newProxyInstance(AgentInfo.class.getClassLoader(),
        new Class<?>[] {AgentInfo.class}, (proxy, method, args) -> switch (method.getName()) {
          case "getLatestMetadata" -> metadata;
          case "getType" -> AgentType.SHELLCODE_AGENT;
          default -> throw new AssertionError("Unexpected agent call: " + method);
        });
  }

  private static void require(boolean condition, String message) {
    if (!condition) throw new AssertionError(message);
  }
}
