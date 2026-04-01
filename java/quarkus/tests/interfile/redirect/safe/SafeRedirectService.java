package interfile.redirect.safe;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.core.Response;
import java.net.URI;

@ApplicationScoped
public class SafeRedirectService {

    // Safe: hardcoded redirect destination
    public Response redirectToDashboard() throws Exception {
        URI target = new URI("/dashboard");
        return Response.seeOther(target).build();
    }
}
