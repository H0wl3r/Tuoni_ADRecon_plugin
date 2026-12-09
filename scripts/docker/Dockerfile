ARG BUILDER_IMAGE

FROM ${BUILDER_IMAGE} AS gradle-seed

FROM mono:6 AS csharp-build
WORKDIR /build/exec-code/win
COPY exec-code/win/ .
RUN set -eu; \
    for format in dotnet-exe dotnet-dll; do \
        msbuild command-adrecon-execunit.csproj /p:Configuration=Release /p:PostBuildEvent= /p:ExecUnitFormat="$format"; \
    done

FROM gradle-seed AS java-build
ENV GRADLE_USER_HOME=/opt/gradle-home
WORKDIR /build
COPY java-plugin/ java-plugin/
COPY --from=csharp-build /build/exec-code/win/ /build/exec-code/win/
WORKDIR /build/java-plugin
ARG GRADLE_CACHE_ID
RUN --mount=type=cache,id=${GRADLE_CACHE_ID},target=/opt/gradle-home,from=gradle-seed,source=/opt/gradle-home,sharing=locked \
    sh ./gradlew build --no-daemon --build-cache

FROM scratch AS dotnet-artifacts
COPY --from=csharp-build /build/exec-code/win/bin/Release/dotnet-exe/command-adrecon-execunit.dotnet_exe /command-adrecon-execunit.dotnet_exe
COPY --from=csharp-build /build/exec-code/win/bin/Release/dotnet-dll/command-adrecon-execunit.dotnet_dll /command-adrecon-execunit.dotnet_dll
COPY --from=csharp-build /build/exec-code/win/bin/Release/dotnet-dll/command-adrecon-execunit.dotnet_dll_method /command-adrecon-execunit.dotnet_dll_method

FROM scratch AS artifacts
COPY --from=dotnet-artifacts / /
ARG VERSION
COPY --from=java-build /build/java-plugin/build/libs/command-plugin-adrecon-${VERSION}.jar /command-plugin-adrecon-${VERSION}.jar
