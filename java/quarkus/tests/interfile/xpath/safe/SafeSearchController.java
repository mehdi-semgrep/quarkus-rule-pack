package interfile.xpath.safe;

import jakarta.ws.rs.Path;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.QueryParam;
import jakarta.inject.Inject;
import org.w3c.dom.NodeList;

@Path("/safe-search")
public class SafeSearchController {

    @Inject
    SafeXPathService xpathService;

    // Safe: integer-parsed input only
    @GET
    public NodeList search(@QueryParam("id") String id) throws Exception {
        int numericId = Integer.parseInt(id);
        return xpathService.findById(numericId);
    }
}
