package com.example.tuoni.command.adrecon;

import com.shelldot.tuoni.plugin.sdk.command.CommandContext;
import com.shelldot.tuoni.plugin.sdk.command.CommandStatus;
import com.shelldot.tuoni.plugin.sdk.command.ExecUnit;
import com.shelldot.tuoni.plugin.sdk.command.ExecUnitCommand;
import com.shelldot.tuoni.plugin.sdk.command.ExecUnitType;
import com.shelldot.tuoni.plugin.sdk.command.result.CommandResultCollection;
import com.shelldot.tuoni.plugin.sdk.command.result.CommandResultEditor;
import com.shelldot.tuoni.plugin.sdk.common.AgentInfo;
import com.shelldot.tuoni.plugin.sdk.common.AgentMetadata;
import com.shelldot.tuoni.plugin.sdk.common.Architecture;
import com.shelldot.tuoni.plugin.sdk.common.OperatingSystem;
import com.shelldot.tuoni.plugin.sdk.common.PluginIpcType;
import com.shelldot.tuoni.plugin.sdk.common.configuration.Configuration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.JsonConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.configuration.MultipartConfiguration;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.CommandUpdateUnsupportedException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.ExecutionException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.SerializationException;
import com.shelldot.tuoni.plugin.sdk.common.exceptions.ValidationException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Set;

public class AdreconCommand implements ExecUnitCommand {

  private static final String SHELLCODE_RESOURCE = "/command-adrecon.shellcode";
  private static final String LINUX_RESOURCE = "/command-adrecon-linux.native64_so";
  private final AgentInfo agentInfo;
  private final Configuration configuration;
  private final AdreconCommandTemplate.CommandKind kind;

  public AdreconCommand(
      int commandId,
      AgentInfo agentInfo,
      Configuration configuration,
      CommandContext commandContext) {
    this(commandId, agentInfo, configuration, commandContext,
        AdreconCommandTemplate.CommandKind.AUDIT);
  }

  AdreconCommand(
      int commandId,
      AgentInfo agentInfo,
      Configuration configuration,
      CommandContext commandContext,
      AdreconCommandTemplate.CommandKind kind) {
    this.agentInfo = agentInfo;
    // The configuration is validated by the template before we are constructed. We keep the
    // raw operator JSON (rather than a re-typed copy) so it can be forwarded verbatim to the
    // managed exec-unit, whose ReconConfig decoder applies the same defaults.
    this.configuration = configuration;
    this.kind = kind;
  }

  @Override
  public Set<ExecUnitType> getSupportedExecUnitTypes() {
    // Report only execution formats available for this invocation's latest agent
    // metadata. Keep this selection consistent with the template's compatibility
    // check and the resource/entrypoint guards in both generation methods.
    return supportedTypes(agentInfo.getLatestMetadata());
  }

  @Override
  public ExecUnit generateExecUnit(ExecUnitType type, String pipeName)
      throws SerializationException, ValidationException {
    AgentMetadata metadata = agentInfo.getLatestMetadata();
    if (!supportedTypes(metadata).contains(type)) {
      throw new SerializationException(
          "Unsupported execution unit type " + type + " for agent " + metadata);
    }
    String resource = switch (type) {
      case SHELLCODE_NATIVE -> SHELLCODE_RESOURCE;
      case DOTNET_DLL -> "/command-adrecon.dotnet_dll";
      case DOTNET_EXE -> "/command-adrecon.dotnet_exe";
      case NATIVE_LIB -> metadata.os() == OperatingSystem.WINDOWS
          ? (metadata.processArch() == Architecture.X86
              ? "/command-adrecon.native32_dll" : "/command-adrecon.native64_dll")
          : LINUX_RESOURCE;
    };
    // The code resource is the executable artifact; configuration is a separate
    // inner payload decoded by the Windows Initialize/Linux run implementation.
    // Extend the shared configuration encoder when fields are added; use the same
    // bytes as generateShellCode and return a
    // fresh buffer at position zero with an exact limit. The SDK adds host framing.
    // Keep Linux's run export and Windows's start export/managed arguments/shellcode patch aligned with the
    // packaged artifact; reject unavailable OS/process-architecture/type combinations.
    return ExecUnit.builder()
        .code(type == ExecUnitType.SHELLCODE_NATIVE
            ? ShellcodeResource.load(getClass(), resource, pipeName)
            : ShellcodeResource.read(getClass(), resource))
        .type(type)
        .ipcType(PluginIpcType.NAMED_PIPE)
        .configuration(serializeConfiguration())
        .entrypoint(switch (type) {
          case DOTNET_DLL -> ShellcodeResource.dllEntrypoint(getClass(), resource);
          case NATIVE_LIB -> metadata.os() == OperatingSystem.WINDOWS ? "start" : "run";
          default -> null;
        })
        .build();
  }

  private ByteBuffer serializeConfiguration() throws SerializationException, ValidationException {
    // Both delivery paths (managed code + generated shellcode) forward the same inner payload,
    // each with its own cursor. The managed ReconConfig decoder reads this exact JSON, so we
    // forward the operator's raw bytes rather than re-encoding a typed copy. An empty object
    // (or an invocation created with a null configuration) yields an empty payload.
    if (configuration == null) {
      return ByteBuffer.allocate(0);
    }
    String jsonText;
    if (configuration instanceof JsonConfiguration json) {
      jsonText = json.toJSON();
    } else if (configuration instanceof MultipartConfiguration multipart) {
      jsonText = multipart.jsonConfiguration() == null
          ? null
          : multipart.jsonConfiguration().toJSON();
    } else {
      throw new ValidationException(
          "Unsupported configuration type: " + configuration.getClass().getName());
    }
    if (jsonText == null) {
      return ByteBuffer.allocate(0);
    }
    try {
      return ByteBuffer.wrap(injectOperation(jsonText).getBytes(StandardCharsets.UTF_8));
    } catch (RuntimeException ex) {
      throw new SerializationException("Failed to encode configuration", ex);
    }
  }

  private String injectOperation(String jsonText) throws SerializationException {
    String trimmed = jsonText.trim();
    if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
      throw new SerializationException("Validated configuration is not a JSON object.");
    }
    StringBuilder fields = new StringBuilder()
        .append("\"operation\":\"").append(kind.operation).append('"');
    if (kind.target != null) {
      fields.append(",\"target\":\"").append(kind.target).append('"');
    }
    String existing = trimmed.substring(1, trimmed.length() - 1).trim();
    if (!existing.isEmpty()) fields.append(',').append(existing);
    return "{" + fields + "}";
  }

  static Set<ExecUnitType> supportedTypes(AgentMetadata metadata) {
    // Managed-only recon. The .NET exec-unit targets AnyCPU, so both x86 and x64 Windows
    // processes are served by the same DLL/EXE. ARM and other platforms have no artifact,
    // and the Linux C++ no-op is not part of this command.
    if (metadata == null || metadata.os() == null) {
      return Set.of();
    }
    return switch (metadata.os()) {
      case WINDOWS -> metadata.processArch() == Architecture.X86
              || metadata.processArch() == Architecture.X64
          ? Set.of(ExecUnitType.DOTNET_DLL, ExecUnitType.DOTNET_EXE) : Set.of();
      default -> Set.of();
    };
  }

  @Override
  public void parseResult(
      ByteBuffer buffer,
      boolean isFinalResult,
      CommandResultCollection previousResult,
      CommandResultEditor editor)
      throws SerializationException {
    if (!buffer.hasRemaining()) {
      return;
    }
    ByteBuffer payload = buffer.slice();
    if (payload.remaining() < 5
        || payload.get() != 'A' || payload.get() != 'D'
        || payload.get() != 'F' || payload.get() != '1') {
      throw new SerializationException("Malformed ADRecon file block header.");
    }
    String fileName = fileName(Byte.toUnsignedInt(payload.get()));
    editor.appendToFile(fileName, payload.slice());
    editor.commit();
  }

  private static String fileName(int id) throws SerializationException {
    return switch (id) {
      case 10 -> "ADRecon-Domain.json";
      case 20 -> "ADRecon-Users.json";
      case 21 -> "ADRecon-Computers.json";
      case 22 -> "ADRecon-Groups.json";
      case 23 -> "ADRecon-Trusts.json";
      case 24 -> "ADRecon-ServiceAccounts.json";
      case 25 -> "ADRecon-PasswordPolicies.json";
      case 26 -> "ADRecon-GPOs.json";
      case 30 -> "ADRecon-Sessions.json";
      case 40 -> "BloodHound-Users.json";
      case 41 -> "BloodHound-Computers.json";
      case 42 -> "BloodHound-Groups.json";
      case 43 -> "BloodHound-Domains.json";
      case 44 -> "ADRecon-Summary.json";
      case 45 -> "BloodHound.zip";
      default -> throw new SerializationException("Unknown ADRecon file id: " + id);
    };
  }

  @Override
  public ByteBuffer serializeCommandUpdate(Configuration updateConfiguration)
      throws SerializationException, ValidationException, CommandUpdateUnsupportedException {
    // Optional: Replace this if the command accepts updates while running.
    // Validate updateConfiguration with explicit patch/replacement semantics and
    // encode only the agreed inner update payload. The native update callback must
    // decode that representation and apply a valid candidate atomically. Return a
    // fresh buffer at position zero; use ValidationException for invalid fields and
    // SerializationException for encoding errors. Keep this exception when updates
    // are unsupported rather than accepting an update that native code ignores.
    throw CommandUpdateUnsupportedException.forTemplateName(kind.commandName);
  }

  @Override
  public void markStatus(CommandStatus status) {
    // No state is owned by the default command. Handle status changes here if added.
    // The host reports lifecycle transitions through status. Track them only when
    // this invocation needs them, releasing server-side state on terminal transitions
    // and tolerating repeated notifications. This hook does not send the native
    // command's terminal IPC message. A command with no owned state can leave it empty.
  }

  @Override
  public void forceStop() throws ExecutionException {
    // No resources are owned by the default command. Release new resources here.
    // Stop work and release resources owned by this Java invocation when the host
    // requests a forced stop. Make cleanup safe after partial initialization and
    // repeated calls, and coordinate it with parsing/status callbacks. Unblock and
    // await owned Java workers before discarding their state; surface an actual stop
    // failure as ExecutionException. Native cancellation and unload cleanup must
    // also be implemented in the exec-unit; this method cannot replace that lifecycle.
    // Server-side cleanup does not prove the agent stopped; later parseResult calls
    // may still arrive. Define whether they are ignored or recreate released Java state.
  }
}
