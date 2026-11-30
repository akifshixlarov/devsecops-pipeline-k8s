FROM mcr.microsoft.com/dotnet/aspnet:8.0-alpine
WORKDIR /app
COPY App.csproj packages.lock.json ./
COPY bin/Release/net8.0/publish/ .
EXPOSE 5000
USER 10004:10004
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://127.0.0.1:5000/health || exit 1
CMD ["dotnet", "App.dll"]
