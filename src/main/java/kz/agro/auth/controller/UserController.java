package kz.agro.auth.controller;

import kz.agro.auth.dto.UserDTO;
import kz.agro.auth.request.UpdateProfileRequest;
import kz.agro.auth.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.security.Principal;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/users")
@RequiredArgsConstructor
public class UserController {

    private final UserService userService;

    @GetMapping("/me")
    public ResponseEntity<UserDTO> getCurrentUser(Principal principal) {
        return ResponseEntity.ok(userService.getCurrentUser(principal));
    }

    @PutMapping("/profile")
    public ResponseEntity<UserDTO> updateProfile(
            Principal principal, // We can extract ID from principal if needed, or assume ID is passed/implied
            @RequestBody UpdateProfileRequest request
    ) {
        // In a real app, extract UUID from principal.
        // For now, assuming Current User. 
        // We need a way to get UUID from Principal. The User entity implements UserDetails, but Principal is usually just Name/Username.
        // We can cast Authentication principal to User.
        var user = (kz.agro.auth.entity.User) ((org.springframework.security.authentication.UsernamePasswordAuthenticationToken) principal).getPrincipal();
        return ResponseEntity.ok(userService.updateProfile(user.getId(), request));
    }

    @PostMapping(value = "/avatar", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<UserDTO> uploadAvatar(
            Principal principal,
            @RequestPart("file") MultipartFile file
    ) {
        return ResponseEntity.ok(userService.uploadAvatar(principal, file));
    }
}
