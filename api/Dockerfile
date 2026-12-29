FROM maven:3.10.2-eclipse-temurin-27 AS builder
WORKDIR /app
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
RUN mvn -B -q package

FROM eclipse-temurin:25-jre
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/app.jar app.jar
USER nobody
EXPOSE 8080
CMD ["java", "-jar", "app.jar"]
