# Imagem única para os módulos Java. Uso:
#   docker build -f Dockerfile.java --build-arg MODULO=escudo-proxy -t escudo-proxy .
FROM maven:3.9-eclipse-temurin-17 AS build
ARG MODULO
WORKDIR /fonte
COPY pom.xml .
COPY escudo-proxy/pom.xml escudo-proxy/
COPY app-alvo/pom.xml app-alvo/
COPY escudo-harness/pom.xml escudo-harness/
RUN mvn -B -q -pl ${MODULO} -am dependency:go-offline
COPY . .
RUN mvn -B -q -pl ${MODULO} -am package -DskipTests \
    && cp ${MODULO}/target/${MODULO}-*.jar /app.jar

FROM eclipse-temurin:17-jre
# Nunca rodar como root: se a aplicação for comprometida, o invasor herda menos poder.
RUN useradd --system --uid 10001 --no-create-home escudo
USER escudo
COPY --from=build --chown=escudo /app.jar /app/app.jar
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
