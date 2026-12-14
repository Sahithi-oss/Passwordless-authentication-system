package com.fido2.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class PasswordlessAuthApplication {

    public static void main(String[] args) {
        SpringApplication.run(PasswordlessAuthApplication.class, args);
    }
}
