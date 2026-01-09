package kz.agro.auth.util;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class FileUrlResolver {

    @Value("${app.public-base-url}")
    private String baseUrl;

    public String resolve(String fileName) {
        return baseUrl + "/files/" + fileName;
    }
}
