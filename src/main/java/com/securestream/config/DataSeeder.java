package com.securestream.config;

import com.securestream.organization.Organization;
import com.securestream.organization.OrganizationRepository;
import com.securestream.user.Role;
import com.securestream.user.User;
import com.securestream.user.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class DataSeeder implements CommandLineRunner {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final OrganizationRepository organizationRepository;

    public DataSeeder(UserRepository userRepository, PasswordEncoder passwordEncoder, OrganizationRepository organizationRepository) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.organizationRepository = organizationRepository;
    }

    @Override
    public void run(String... args) throws Exception {
        // Seed default Organization
        Organization org = organizationRepository.findBySlug("cyberdefend-global")
                .orElseGet(() -> {
                    Organization newOrg = Organization.builder()
                            .name("CyberDefend Global")
                            .slug("cyberdefend-global")
                            .plan(Organization.Plan.PRO)
                            .build();
                    Organization saved = organizationRepository.save(newOrg);
                    System.out.println("Default organization seeded: CyberDefend Global");
                    return saved;
                });

        // Seed Admin user
        String adminEmail = "shaikmusheer07@gmail.com";
        if (!userRepository.existsByEmail(adminEmail)) {
            User admin = User.builder()
                    .username("Musheer")
                    .email(adminEmail)
                    .passwordHash(passwordEncoder.encode("Sm50738789@"))
                    .role(Role.ADMIN)
                    .active(true)
                    .organization(org)
                    .build();
            userRepository.save(admin);
            System.out.println("Admin user seeded successfully with org: " + org.getName());
        }

        // Seed Analyst user
        if (!userRepository.existsByEmail("analyst@securestream.com")) {
            User analyst = User.builder()
                    .username("analyst_sec")
                    .email("analyst@securestream.com")
                    .passwordHash(passwordEncoder.encode("Analyst123!"))
                    .role(Role.ANALYST)
                    .active(true)
                    .organization(org)
                    .build();
            userRepository.save(analyst);
            System.out.println("Analyst user seeded successfully.");
        }

        // Seed Viewer user
        if (!userRepository.existsByEmail("viewer@securestream.com")) {
            User viewer = User.builder()
                    .username("viewer_audit")
                    .email("viewer@securestream.com")
                    .passwordHash(passwordEncoder.encode("Viewer123!"))
                    .role(Role.VIEWER)
                    .active(true)
                    .organization(org)
                    .build();
            userRepository.save(viewer);
            System.out.println("Viewer user seeded successfully.");
        }
    }
}
