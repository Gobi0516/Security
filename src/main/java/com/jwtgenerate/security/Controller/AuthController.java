package com.jwtgenerate.security.Controller;

import com.jwtgenerate.security.Config.JwtService;
import com.jwtgenerate.security.Model.Role;
import com.jwtgenerate.security.Model.UserEntity;
import com.jwtgenerate.security.Repository.UserRepository;
import com.jwtgenerate.security.dto.AuthRequest;
import com.jwtgenerate.security.dto.AuthResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.*;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthenticationManager authManager;
    private final UserDetailsService userDetailsService;
    private final JwtService jwtService;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @PostMapping("/register")
    public String register(@RequestBody AuthRequest request) {
        if (userRepository.findByUsername(request.getUsername()).isPresent()) {
            return "Username already exists!";
        }

        String requestedRole = request.getRole();
        Role role;

        try {
            role = (requestedRole == null || requestedRole.isBlank())
                    ? Role.ROLE_USER   // default
                    : Role.valueOf(requestedRole.toUpperCase()); // parse safely
        } catch (IllegalArgumentException e) {
            return "Invalid role!";
        }

        UserEntity user = new UserEntity();
        user.setUsername(request.getUsername());
        user.setPassword(passwordEncoder.encode(request.getPassword())); // 🔑 bcrypt
        user.setRole(role); // ✅ use the safely parsed role

        userRepository.save(user);

        return "User registered successfully!";
    }

    @PostMapping("/login")
    public AuthResponse login(@RequestBody AuthRequest request) {
        System.out.println("Login request for user: " + request.getUsername());
        try {
            authManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getUsername(), request.getPassword()
                    )
            );
        } catch (Exception e) {
            e.printStackTrace(); // 👈 see exact error in console
            throw e;
        }

        UserDetails userDetails = userDetailsService.loadUserByUsername(request.getUsername());
        String token = jwtService.generateToken(userDetails);

        return new AuthResponse(token);
    }
}

