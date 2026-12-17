FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -q package
COPY src src
RUN mvn -q package

# Strict mode. Clause 5.6.2.2.4 step 2(c) moves the control time back if a CRL is not fresh. DSS 6.5.1 has the step, but waits for
# the result FAILED, while its freshness check returns INDETERMINATE. The patch corrects that comparison.
RUN mvn -q dependency:unpack -Dartifact=eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1:jar:sources -DoutputDirectory=/dss \
 && file=$(find /dss -name ValidationTimeSliding.java) \
 && sed -i 's/Indication.FAILED.equals(execute.getConclusion/!Indication.PASSED.equals(execute.getConclusion/w /dss/changed' $file \
 && test -s /dss/changed && javac -nowarn -cp 'target/lib/*' -d /app/patch $file

FROM eclipse-temurin:21-jre
COPY --from=build /app/target/lib /app/lib
COPY --from=build /app/target/dss-check-1.jar /app/lib/
COPY --from=build /app/patch /app/patch
ENTRYPOINT ["java", "-cp", "/app/lib/*", "DssCheck"]
