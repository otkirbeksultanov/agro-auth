package kz.agro.auth.service;

import kz.agro.auth.dto.UserDTO;
import kz.agro.auth.request.UpdateProfileRequest;
import org.springframework.web.multipart.MultipartFile;

import java.security.Principal;
import java.util.UUID;

public interface UserService {
    UserDTO getCurrentUser(Principal principal);
    UserDTO updateProfile(UUID userId, UpdateProfileRequest request);
    UserDTO uploadAvatar(Principal principal, MultipartFile file);
}
