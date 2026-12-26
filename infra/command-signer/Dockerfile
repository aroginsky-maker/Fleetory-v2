# Official runtime manifest verified when this deployment profile was introduced.
FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7
WORKDIR /app
COPY publish/ ./
COPY entrypoint.sh ./entrypoint.sh
RUN chmod 0555 /app/entrypoint.sh
ENV DOTNET_ENVIRONMENT=Production DOTNET_EnableDiagnostics=0 ASPNETCORE_HTTP_PORTS=""
USER $APP_UID
EXPOSE 9443
ENTRYPOINT ["/app/entrypoint.sh"]
