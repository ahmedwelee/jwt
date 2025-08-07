package com.security.security.auth;

import com.security.security.Config.JwtService;
import com.security.security.Entities.User;
import com.security.security.Repositories.UserRepository;
import com.security.security.Role;
import com.security.security.tfa.TowFactorAuthenticationSecret;
import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthenticationService {
    private final UserRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final TowFactorAuthenticationSecret tfaSecret;

    private final AuthenticationManager authenticationManager;


    public AuthenticationResponse register(RegisterRequest request) {

        var user = User.builder()
                .firstName(request.getFirstname())
                .lastName(request.getLastname())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .role(Role.USER)
                .mfaEnabled(request.isMfaEnabled())
                .build();
        if (request.isMfaEnabled()){
            user.setSecret(tfaSecret.generateNewSecret());
        }
        repository.save(user);
        var jwtToken = jwtService.generateToken(user) ;
        return AuthenticationResponse.builder()
                .secretImageUri(tfaSecret.generateQrCodeImageUri(user.getSecret()))
                . token(jwtToken)
                . mfaEnabled(request.isMfaEnabled())
                . build();

    }

    public AuthenticationResponse authenticate(AuthenticationRequest request) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );
        var user = repository.findByEmail(request.getEmail())
                .orElseThrow();
        if (user.isMfaEnabled()){
            return AuthenticationResponse.builder()
                    . token("")
                    . mfaEnabled(true)
                    . build();
        }
        var jwtToken = jwtService.generateToken(user) ;
        return AuthenticationResponse.builder()
                . token(jwtToken)
                . mfaEnabled(false)
                . build();
    }

    public AuthenticationResponse verifyCode(VerificationRequest verificationRequest) {
        User user = repository
                .findByEmail(verificationRequest.getEmail())
                .orElseThrow(() -> new EntityNotFoundException(
                        String.format("No user found with %S", verificationRequest.getEmail()))
                );
        if (tfaSecret.isOtpNotValid(user.getSecret(), verificationRequest.getCode())) {

            throw new BadCredentialsException("Code is not correct");
        }
        var jwtToken = jwtService.generateToken(user);
        return AuthenticationResponse.builder()
                .token(jwtToken)
                .mfaEnabled(user.isMfaEnabled())
                .build();
    }
}
