package com.karim.util;

import java.security.Key;
import java.util.Date;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

@Component
public class JwtUtil {

    // SECRET KEY (minimum 256-bit for HS256)
    private static final String SECRET_KEY =
            "qwertyuioplkjhgfdsazxcvbnmmnbvcxzlkjhgfdsapoiuytrewq";

    // Token validity: 10 minutes
    private static final long EXPIRATION_TIME = 10 * 60 * 1000;

    /* ===================== GENERATE TOKEN ===================== */
    public static String generateToken(UserDetails userDetails) {

        return Jwts.builder()
                .setSubject(userDetails.getUsername())
                .setIssuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis() + EXPIRATION_TIME))
                .signWith(getSignKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    /* ===================== EXTRACT USERNAME ===================== */
    public static String extractUsername(String token) {
        return getClaims(token).getSubject();
    }

    /* ===================== VALIDATE TOKEN ===================== */
    public static boolean isTokenValid(String token, UserDetails userDetails) {
        final String username = extractUsername(token);
        return username.equals(userDetails.getUsername()) && !isTokenExpired(token);
    }

    /* ===================== CHECK EXPIRY ===================== */
    private static boolean isTokenExpired(String token) {
        return getClaims(token).getExpiration().before(new Date());
    }

    /* ===================== GET CLAIMS ===================== */
    private static Claims getClaims(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(getSignKey())
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    /* ===================== SIGNING KEY ===================== */
    private static Key getSignKey() {
        return Keys.hmacShaKeyFor(SECRET_KEY.getBytes());
    }
}
