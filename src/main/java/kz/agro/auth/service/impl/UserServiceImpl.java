package kz.agro.auth.service.impl;

import kz.agro.auth.dto.UserDTO;
import kz.agro.auth.entity.User;
import kz.agro.auth.mapper.UserMapper;
import kz.agro.auth.repository.UserRepository;
import kz.agro.auth.request.UpdateProfileRequest;
import kz.agro.auth.service.MinioService;
import kz.agro.auth.service.KeycloakAdminRestService;
import kz.agro.auth.service.UserService;
import kz.agro.auth.util.FileUrlResolver;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.security.Principal;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class UserServiceImpl implements UserService {

    private final UserRepository repository;
    private final MinioService minioService;
    private final UserMapper userMapper;
    private final FileUrlResolver fileUrlResolver;
    private final KeycloakAdminRestService keycloakAdminRestService;

    @Override
    public UserDTO getCurrentUser(Principal principal) {
        if (!(principal instanceof JwtAuthenticationToken jwtAuth)) {
            throw new RuntimeException("Unsupported authentication type: " + principal.getClass());
        }

        Jwt jwt = jwtAuth.getToken();
        String username = jwt.getClaimAsString("preferred_username");

        User user = repository.findByKeycloakUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found: " + username));

        UserDTO userDTO = userMapper.toDto(user);

        if (user.getAvatar() != null) {
            userDTO.setAvatar(
                    fileUrlResolver.resolve(user.getAvatar()));
        }

        return userDTO;
    }

    @Override
    public UserDTO updateProfile(UUID userId, UpdateProfileRequest request) {
        var user = repository.findById(userId).orElseThrow();

        if (request.getFirstName() != null)
            user.setFirstName(request.getFirstName());
        if (request.getLastName() != null)
            user.setLastName(request.getLastName());

        if (request.getPhone() != null && !request.getPhone().equals(user.getPhone())) {
            user.setPhone(request.getPhone());
        }

        if (request.getEmail() != null && !request.getEmail().equals(user.getEmail())) {
            user.setEmail(request.getEmail());
        }

        if (request.getRole() != null)
            user.setRole(request.getRole());

        repository.save(user);

        // Sync with Keycloak
        if (user.getKeycloakId() != null) {
            keycloakAdminRestService.updateUser(
                    user.getKeycloakId(),
                    user.getKeycloakUsername(),
                    user.getEmail(),
                    user.getFirstName(),
                    user.getLastName(),
                    user.getPhone());
        }

        UserDTO dto = userMapper.toDto(user);

        if (user.getAvatar() != null) {
            dto.setAvatar(fileUrlResolver.resolve(user.getAvatar()));
        }

        return dto;

    }

    @Override
    public UserDTO uploadAvatar(Principal principal, MultipartFile file) {
        if (!(principal instanceof JwtAuthenticationToken jwtAuth)) {
            throw new RuntimeException("Unsupported authentication type: " + principal.getClass());
        }

        Jwt jwt = jwtAuth.getToken();
        String username = jwt.getClaimAsString("preferred_username");

        User user = repository.findByKeycloakUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found: " + username));

        String fileName = minioService.uploadFile(file);
        user.setAvatar(fileName);
        repository.save(user);

        return userMapper.toDto(user);
    }
}
