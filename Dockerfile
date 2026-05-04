FROM 477873957424.dkr.ecr.us-east-1.amazonaws.com/base_app_java:17-jre-alpine
LABEL name=ms-active-directory-auth

RUN apk add --no-cache bash curl busybox-extras
RUN addgroup --system javauser && adduser -S -s /bin/false -G javauser javauser
RUN mkdir -p /opt/ms-active-directory-auth && chown javauser:javauser /opt/ms-active-directory-auth

WORKDIR /opt/ms-active-directory-auth
USER javauser

COPY /target/*.jar /opt/ms-active-directory-auth/app.jar
COPY security/java.security /opt/java/openjdk/conf/security/java.security

CMD ["java", "-Dcom.sun.jndi.ldap.object.disableEndpointIdentification=true", "-jar", "app.jar"]
