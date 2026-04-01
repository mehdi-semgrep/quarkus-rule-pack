package interfile.xpath.vuln;

import jakarta.ws.rs.Path;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.QueryParam;
import jakarta.inject.Inject;
import org.w3c.dom.NodeList;

@Path("/search")
public class SearchController {

    @Inject
    XPathService xpathService;

    // Jakarta @QueryParam -> cross-file XPath injection
    @GET
    public NodeList search(@QueryParam("expr") String expr) throws Exception {
        return xpathService.queryDocument(expr);
    }
}
