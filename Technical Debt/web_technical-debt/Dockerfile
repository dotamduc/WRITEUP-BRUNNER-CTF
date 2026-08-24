FROM mono:6.6.0.161

ENV DEBIAN_FRONTEND=noninteractive

RUN echo "deb http://archive.debian.org/debian stretch main contrib non-free" > /etc/apt/sources.list

RUN apt-get update; \
    apt install -y apt-transport-https \
    && apt-get install -y mono-xsp4 unzip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY NewsBoard .
RUN mkdir -p packages/MySql.Data.8.0.11 packages/MySql.Data.EntityFramework.8.0.11 packages/Google.Protobuf.3.5.1 \
    && curl -fsSL https://www.nuget.org/api/v2/package/MySql.Data/8.0.11 -o /tmp/mysql-data.nupkg \
    && curl -fsSL https://www.nuget.org/api/v2/package/MySql.Data.EntityFramework/8.0.11 -o /tmp/mysql-ef.nupkg \
    && curl -fsSL https://www.nuget.org/api/v2/package/Google.Protobuf/3.5.1 -o /tmp/google-protobuf.nupkg \
    && unzip -q /tmp/mysql-data.nupkg -d packages/MySql.Data.8.0.11 \
    && unzip -q /tmp/mysql-ef.nupkg -d packages/MySql.Data.EntityFramework.8.0.11 \
      && unzip -q /tmp/google-protobuf.nupkg -d packages/Google.Protobuf.3.5.1 \
      && rm -f /tmp/*.nupkg
RUN curl -fsSL https://dist.nuget.org/win-x86-commandline/v6.11.1/nuget.exe -o /tmp/nuget.exe \
      && mono /tmp/nuget.exe install Microsoft.Owin.Host.SystemWeb -Version 4.2.2 -DependencyVersion Lowest -OutputDirectory packages \
      && mono /tmp/nuget.exe install Microsoft.Owin.Security.Cookies -Version 4.2.2 -DependencyVersion Lowest -OutputDirectory packages \
      && mono /tmp/nuget.exe install Microsoft.Owin.Security.WsFederation -Version 4.2.2 -DependencyVersion Lowest -OutputDirectory packages \
      && rm -f /tmp/nuget.exe
RUN msbuild ./NewsBoard.sln /t:restore /p:RestorePackagesConfig=true && msbuild ./NewsBoard.sln

EXPOSE 8080

RUN echo "brunner{REDACTED}" > /flag_`openssl rand -hex 8`.txt

CMD ["xsp4", "--nonstop", "--address", "0.0.0.0", "--port", "8080", "--applications=/:."]
