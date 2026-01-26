package kz.agro.auth.controller;

import kz.agro.auth.dto.UserDTO;
import kz.agro.auth.entity.User;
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
        return ResponseEntity.ok(userService.updateProfile(userService.getCurrentUser(principal).getId(), request));
    }

    @PostMapping(value = "/avatar", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<UserDTO> uploadAvatar(
            Principal principal,
            @RequestPart("file") MultipartFile file
    ) {
        UserDTO user = userService.getCurrentUser(principal);

        String username = user.getPhone() != null && !user.getPhone().isBlank()
                ? user.getPhone()
                : user.getEmail();
        return ResponseEntity.ok(userService.uploadAvatar(username, file));
    }
}
