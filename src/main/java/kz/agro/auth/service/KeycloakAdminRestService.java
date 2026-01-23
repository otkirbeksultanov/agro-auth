package kz.agro.auth.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;

import java.util.*;

@Service
public class KeycloakAdminRestService {

    @Value("${keycloak.auth-server-url}")
    private String authServerUrl;

    @Value("${keycloak.realm}")
    private String realm;

    @Value("${keycloak.admin.client-id}")
    private String adminClientId;

    @Value("${keycloak.admin.client-secret}")
    private String adminClientSecret;

    private final RestTemplate restTemplate = new RestTemplate();

    private String getAdminToken() {
        String tokenUrl = authServerUrl + "/realms/" + realm + "/protocol/openid-connect/token";

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "client_credentials");
        form.add("client_id", adminClientId);
        form.add("client_secret", adminClientSecret);

        HttpEntity<MultiValueMap<String, String>> entity = new HttpEntity<>(form, headers);

        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> response = restTemplate.postForObject(tokenUrl, entity, Map.class);
            return (String) response.get("access_token");
        } catch (Exception e) {
            throw new RuntimeException("Failed to obtain Keycloak admin token", e);
        }
    }

    public String createUser(String username, String phone, List<String> roles) {
        String token = getAdminToken();

        // 1) Create user
        String createUrl = authServerUrl + "/admin/realms/" + realm + "/users";

        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        headers.setContentType(MediaType.APPLICATION_JSON);

        Map<String, Object> user = new HashMap<>();
        user.put("username", username);
        user.put("enabled", true);
        user.put("emailVerified", true);
        user.put("requiredActions", Collections.emptyList());

        Map<String, List<String>> attributes = new HashMap<>();
        attributes.put("phone", Collections.singletonList(phone));
        user.put("attributes", attributes);

        HttpEntity<Map<String, Object>> entity = new HttpEntity<>(user, headers);

        ResponseEntity<Void> createResponse = restTemplate.exchange(createUrl, HttpMethod.POST, entity, Void.class);

        if (createResponse.getStatusCode() != HttpStatus.CREATED) {
            // Handle case where user might already exist in Keycloak but not in local DB
            if (createResponse.getStatusCode() == HttpStatus.CONFLICT) {
                // Try to find existing user ID
                return findUserIdByUsername(token, username);
            }
            throw new RuntimeException("Failed to create user in Keycloak: " + createResponse.getStatusCode());
        }

        // Get userId from Location header
        String location = createResponse.getHeaders().getLocation().toString();
        String userId = location.substring(location.lastIndexOf("/") + 1);

        // 2) Set stable internal password
        setUserPassword(userId, username); // We'll use the generated username as password logic for consistent
                                           // registration if needed, but verifyOtp uses UUID

        // 3) Assign roles if any
        if (roles != null && !roles.isEmpty()) {
            assignRealmRoles(headers, userId, roles);
        }

        return userId;
    }

    public void setUserPassword(String userId, String password) {
        String token = getAdminToken();
        String resetPassUrl = authServerUrl + "/admin/realms/" + realm + "/users/" + userId + "/reset-password";

        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        headers.setContentType(MediaType.APPLICATION_JSON);

        Map<String, Object> pass = new HashMap<>();
        pass.put("type", "password");
        pass.put("value", password);
        pass.put("temporary", false);

        restTemplate.exchange(resetPassUrl, HttpMethod.PUT, new HttpEntity<>(pass, headers), Void.class);
    }

    public Map<String, Object> getUserToken(String username, String password) {
        String tokenUrl = authServerUrl + "/realms/" + realm + "/protocol/openid-connect/token";

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "password");
        form.add("client_id", adminClientId);
        form.add("client_secret", adminClientSecret);
        form.add("username", username);
        form.add("password", password); // Dynamic password provided from auth service

        HttpEntity<MultiValueMap<String, String>> entity = new HttpEntity<>(form, headers);

        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> response = restTemplate.postForObject(tokenUrl, entity, Map.class);
            return response;
        } catch (Exception e) {
            throw new RuntimeException("Failed to exchange OTP for Keycloak token", e);
        }
    }

    public Map<String, Object> refreshUserToken(String refreshToken) {
        String tokenUrl = authServerUrl + "/realms/" + realm + "/protocol/openid-connect/token";

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "refresh_token");
        form.add("client_id", adminClientId);
        form.add("client_secret", adminClientSecret);
        form.add("refresh_token", refreshToken);

        HttpEntity<MultiValueMap<String, String>> entity = new HttpEntity<>(form, headers);

        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> response = restTemplate.postForObject(tokenUrl, entity, Map.class);
            return response;
        } catch (Exception e) {
            throw new RuntimeException("Failed to refresh Keycloak token", e);
        }
    }

    private String findUserIdByUsername(String token, String username) {
        String url = authServerUrl + "/admin/realms/" + realm + "/users?username=" + username;
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        HttpEntity<Void> entity = new HttpEntity<>(headers);

        @SuppressWarnings("rawtypes")
        ResponseEntity<List> response = restTemplate.exchange(url, HttpMethod.GET, entity, List.class);
        if (response.getBody() != null && !response.getBody().isEmpty()) {
            @SuppressWarnings("unchecked")
            Map<String, Object> user = (Map<String, Object>) response.getBody().get(0);
            return (String) user.get("id");
        }
        throw new RuntimeException("User not found in Keycloak after conflict");
    }

    private void assignRealmRoles(HttpHeaders headers, String userId, List<String> roles) {
        String url = authServerUrl + "/admin/realms/" + realm + "/users/" + userId + "/role-mappings/realm";

        List<Map<String, Object>> roleReps = new ArrayList<>();

        for (String role : roles) {
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> roleObj = restTemplate.exchange(
                        authServerUrl + "/admin/realms/" + realm + "/roles/" + role,
                        HttpMethod.GET,
                        new HttpEntity<>(headers),
                        Map.class).getBody();

                if (roleObj != null) {
                    roleReps.add(roleObj);
                }
            } catch (Exception e) {
                // Ignore if role not found or other error for now
                System.err.println("Could not find role: " + role);
            }
        }

        if (!roleReps.isEmpty()) {
            restTemplate.exchange(url, HttpMethod.POST, new HttpEntity<>(roleReps, headers), Void.class);
        }
    }
}
