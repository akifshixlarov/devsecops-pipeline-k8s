FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY pom.xml .
COPY target/*.jar app.jar
EXPOSE 8081
USER 10003:10003
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://127.0.0.1:8081/health || exit 1
CMD ["java", "-jar", "app.jar"]
