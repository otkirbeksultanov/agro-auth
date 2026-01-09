package kz.agro.auth.util;

import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
@Slf4j
public class FileUrlResolver {

    @Value("${app.public-base-url}")
    private String baseUrl;

    @PostConstruct
    public void init() {
        log.info("FileUrlResolver configured with baseUrl: {}", baseUrl);
    }

    public String resolve(String fileName) {
        String url = baseUrl + "/files/" + fileName;
        log.debug("Resolving file url for: {} -> {}", fileName, url);
        return url;
    }
}
