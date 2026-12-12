FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7
WORKDIR /app
COPY publish/ /app/
ENV DOTNET_ENVIRONMENT=Production DOTNET_EnableDiagnostics=0 ASPNETCORE_URLS=""
USER $APP_UID
ENTRYPOINT ["dotnet", "/app/Fleetory.Server.dll"]
