package interfile.ssrf.safe;

import jakarta.enterprise.context.ApplicationScoped;
import java.net.URL;

@ApplicationScoped
public class SafeHttpFetchService {

    // Safe: hardcoded base URL with sanitized integer parameter
    public Object fetchById(int id) throws Exception {
        URL url = new URL("https://api.internal.com/items/" + id);
        return url.openConnection().getContent();
    }
}
