# ---- Compilación ----
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
COPY src ./src
# Caché de dependencias de Maven entre builds
RUN --mount=type=cache,target=/root/.m2 mvn -B -DskipTests package

# ---- Ejecución ----
FROM eclipse-temurin:21-jre
WORKDIR /app
RUN useradd --system --uid 10001 ssdc \
 && mkdir -p /var/log/ssdc /app/uploads \
 && chown -R ssdc:ssdc /var/log/ssdc /app
COPY --from=build /src/target/*.jar /app/app.jar
USER ssdc
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
