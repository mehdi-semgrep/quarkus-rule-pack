package interfile.redirect.vuln;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.core.Response;
import java.net.URI;

@ApplicationScoped
public class RedirectService {

    // Sink: tainted URL used in redirect
    public Response redirectTo(String url) throws Exception {
        URI target = new URI(url);
        return Response.seeOther(target).build();
    }
}
