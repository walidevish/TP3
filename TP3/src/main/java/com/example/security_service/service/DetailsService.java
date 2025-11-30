package com.example.security_service.service;


import com.example.security_service.FeignClient.ChercheurClient;
import com.example.security_service.FeignClient.EnseignantClient;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Map;

@Service
public class DetailsService implements UserDetailsService {

    private final EnseignantClient enseignantClient;
    private final ChercheurClient chercheurClient;

    public DetailsService(EnseignantClient enseignantClient, ChercheurClient chercheurClient) {
        this.enseignantClient = enseignantClient;
        this.chercheurClient = chercheurClient;
    }

    @Override
    public UserDetails loadUserByUsername(String nomPrenom) throws UsernameNotFoundException {
        String[] parts = nomPrenom.split(":");
        if (parts.length != 2) {
            throw new UsernameNotFoundException("Invalid username format. Expected: email:type");
        }

        String email = parts[0];
        String userType = parts[1];

        Map<String, Object> userInfos;

        if (userType.equalsIgnoreCase("ENSEIGNANT")) {
            userInfos = enseignantClient.getByEmail(email);
        } else if (userType.equalsIgnoreCase("CHERCHEUR")) {
            userInfos = chercheurClient.getByEmail(email);
        } else {
            throw new UsernameNotFoundException("Unknown user type: " + userType);
        }

        if (userInfos == null || userInfos.isEmpty()) {
            throw new UsernameNotFoundException("User not found with email: " + email);
        }

        String userEmail = (String) userInfos.get("email");
        String password = (String) userInfos.get("motDePasse");
        String scope = (String) userInfos.get("scope");

        if (userEmail == null || password == null || scope == null) {
            throw new UsernameNotFoundException("User data incomplete for: " + email);
        }

        Collection<GrantedAuthority> authorities = new ArrayList<>();
        authorities.add(new SimpleGrantedAuthority(scope));

        return org.springframework.security.core.userdetails.User
                .withUsername(userEmail)
                .password(password)
                .authorities(authorities)
                .build();
    }
}


