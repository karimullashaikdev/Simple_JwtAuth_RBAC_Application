package com.karim.controller;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.karim.dto.AuthRequest;
import com.karim.util.JwtUtil;

@RestController
@RequestMapping("/auth")
public class AuthController {

	private final JwtUtil jwtUtil;
	private final AuthenticationManager authManager;
	private final UserDetailsService detailsService;

	public AuthController(AuthenticationManager authManager, UserDetailsService detailsService, JwtUtil jwtUtil) {
		this.authManager = authManager;
		this.detailsService = detailsService;
		this.jwtUtil = jwtUtil;
	}

	@PostMapping("/login")
	public String login(@RequestBody AuthRequest request) {

		// 1️⃣ Authenticate username & password
		authManager.authenticate(new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));

		// 2️⃣ Load user details (from in-memory)
		UserDetails userDetails = detailsService.loadUserByUsername(request.getUsername());

		// 3️⃣ Generate JWT using UserDetails
		String token = JwtUtil.generateToken(userDetails);

		// 4️⃣ Return token
		return token;
	}

}
