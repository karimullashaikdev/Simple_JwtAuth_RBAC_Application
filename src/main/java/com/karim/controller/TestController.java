package com.karim.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping
public class TestController {

	@GetMapping("/admin/dashboard")
	@PreAuthorize("hasRole('ADMIN')")
	public String admin() {
		return "This is Admin url";
	}

	@GetMapping("/user/profile")
	@PreAuthorize("hasRole('USER')")
	public String user() {
		return "This is User url";
	}

	@GetMapping("/public")
	public String publicpoint() {
		return "This is public url";
	}

	@GetMapping("/private")
	public String privatepoint() {
		return "This is private url";
	}
}
