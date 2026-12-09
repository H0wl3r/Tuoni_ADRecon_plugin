plugins {
  java
}

group = "com.example.tuoni.command.adrecon"
version = "1.0.0"

repositories {
  mavenCentral()
}

dependencies {
  testImplementation("com.shelldot:tuoni-plugin-sdk:0.15.0")
  // Match the SDK used by the examples. Tuoni supplies it at runtime.
  // Add any implementation-only parser/library dependencies explicitly and package
  // their runtime classes in the distributed plugin; compileOnly is appropriate for
  // the host-provided SDK, not a new private dependency. See docs/building.md.
  compileOnly("com.shelldot:tuoni-plugin-sdk:0.15.0")
}

tasks.compileJava {
  options.release = 25
}

tasks.jar {
  // TODO: Replace the plugin identity before distributing your plugin.
  // These manifest attributes identify the provider to Tuoni, independently of its
  // command name and Java package. Choose a unique stable Plugin-Id, keep the version
  // aligned with project.version, and supply the actual provider/name/description/URL.
  // Preserve the service-provider registration and native resource names when
  // renaming the scaffold, or update their Java/build consumers together.
  manifest {
    attributes(
        "Plugin-Id" to "adrecon",
        "Plugin-Version" to project.version.toString(),
        "Plugin-Provider" to "H0wl3r",
        "Plugin-Name" to "Adrecon Command Plugin",
        "Plugin-Description" to "Focused Active Directory LDAP audit, inventory, and scoped session discovery",
        "Plugin-Url" to "https://h0wl3r.github.io/"
    )
  }
}

val managedArtifacts: Map<String, String> = mapOf(
    "../exec-code/win/bin/Release/dotnet-exe/command-adrecon-execunit.dotnet_exe" to "command-adrecon.dotnet_exe",
    "../exec-code/win/bin/Release/dotnet-dll/command-adrecon-execunit.dotnet_dll" to "command-adrecon.dotnet_dll",
    "../exec-code/win/bin/Release/dotnet-dll/command-adrecon-execunit.dotnet_dll_method" to "command-adrecon.dotnet_dll_method"
)

val execUnitFormatsCheck by tasks.registering(JavaExec::class) {
  dependsOn(tasks.testClasses)
  classpath = sourceSets.test.get().runtimeClasspath
  mainClass.set("com.example.tuoni.command.adrecon.ExecUnitFormatsCheck")
}

val adreconConfigCheck by tasks.registering(JavaExec::class) {
  dependsOn(tasks.testClasses)
  classpath = sourceSets.test.get().runtimeClasspath
  mainClass.set("com.example.tuoni.command.adrecon.AdreconConfigCheck")
}

tasks.check { dependsOn(execUnitFormatsCheck, adreconConfigCheck) }
tasks.test {
  exclude("**/ExecUnitFormatsCheck*.class", "**/AdreconConfigCheck*.class")
}

tasks.processResources {
  managedArtifacts.forEach { (source, resource) ->
    from(source) { rename { resource } }
  }
  doFirst {
    managedArtifacts.keys.forEach { source ->
      val file = file(source)
      if (!file.isFile || file.length() == 0L) throw GradleException("Missing or empty $source")
    }
  }
}
