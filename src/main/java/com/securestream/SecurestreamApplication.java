package com.securestream;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class SecurestreamApplication
{

	public static void main(String[] args)
	{
		SpringApplication.run(SecurestreamApplication.class, args);
	}

}
