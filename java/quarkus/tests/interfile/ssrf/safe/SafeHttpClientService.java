package interfile.ssrf.safe;

import java.net.URI;
import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class SafeHttpClientService {

    // Safe: base URL is hardcoded literal
    public Object fetchById(String id) {
        URI base = URI.create("https://api.internal.com/v1");
        return RestClientBuilder.newBuilder().baseUri(base).build();
    }
}
