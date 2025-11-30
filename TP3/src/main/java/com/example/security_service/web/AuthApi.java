package com.example.security_service.web;

import com.example.security_service.service.DetailsService;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors;

@RestController

public class AuthApi {

    private final AuthenticationManager authenticationManager;
    private final JwtEncoder jwtEncoder;
    private final JwtDecoder jwtDecoder;
    private final DetailsService userDetailsService;

    public AuthApi(AuthenticationManager authenticationManager, JwtEncoder jwtEncoder, JwtDecoder jwtDecoder, DetailsService userDetailsService) {
        this.authenticationManager = authenticationManager;
        this.jwtEncoder = jwtEncoder;
        this.jwtDecoder = jwtDecoder;
        this.userDetailsService = userDetailsService;
    }

    @PostMapping("/login")
    Map<String, String> login(String username, String password, String userType) {

        String combined = username+":"+userType;

        Map<String, String> ID_token = new HashMap<>();
        Instant instant = Instant.now();

        //verify authentification
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(combined, password)
        );

        //get scope
        String scope = authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority).collect(Collectors.joining(" "));

        // create Token ID

        // Access Token
        JwtClaimsSet jwtClaimsSet_accessToken = JwtClaimsSet.builder()
                .subject(authentication.getName())
                .issuer("Security_Service")
                .issuedAt(instant)
                .expiresAt(instant.plus(2, ChronoUnit.MINUTES))
                .claim("scope", scope)
                .build();
        String access_token = jwtEncoder.encode(JwtEncoderParameters.from(jwtClaimsSet_accessToken)).getTokenValue();

        // Refresh Token
        JwtClaimsSet jwtClaimsSet_refreshToken = JwtClaimsSet.builder()
                .subject(authentication.getName())
                .issuer("Security_Service")
                .issuedAt(instant)
                .expiresAt(instant.plus(15, ChronoUnit.MINUTES))
                .build();
        String refresh_token =jwtEncoder.encode(JwtEncoderParameters.from(jwtClaimsSet_refreshToken)).getTokenValue();

        ID_token.put("access_token", access_token);
        ID_token.put("refresh_token", refresh_token);

        return ID_token;
    }

    @PostMapping("/refresh")
    public Map<String, String> refresh(String refresh_token, String userType) {

        Map<String, String> ID_token = new HashMap<>();
        Instant instant = Instant.now();

        if(refresh_token == null){
            ID_token.put("access_token", "null - " + HttpStatus.UNAUTHORIZED);
            return ID_token;
        }
        //verify signature
        Jwt decodedToken = jwtDecoder.decode(refresh_token);

        String username = decodedToken.getSubject();
        String  combined = username+":"+userType;

        UserDetails userDetails = userDetailsService.loadUserByUsername(combined);

        //create Access Token

        //get scope
        String scope = userDetails.getAuthorities().stream().map(GrantedAuthority::getAuthority).collect(Collectors.joining(" "));

        // Access Token
        JwtClaimsSet jwtClaimsSet_accessToken = JwtClaimsSet.builder()
                .subject(userDetails.getUsername())
                .issuer("Security_Service")
                .issuedAt(instant)
                .expiresAt(instant.plus(2, ChronoUnit.MINUTES))
                .claim("scope", scope)
                .build();
        String access_token = jwtEncoder.encode(JwtEncoderParameters.from(jwtClaimsSet_accessToken)).getTokenValue();

        ID_token.put("access_token", access_token);
        ID_token.put("refresh_token", refresh_token);

        return ID_token;
    }
}
