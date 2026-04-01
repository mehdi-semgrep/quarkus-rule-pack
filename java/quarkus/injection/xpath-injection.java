import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.QueryParam;
import javax.ws.rs.PathParam;
import javax.ws.rs.FormParam;
import javax.ws.rs.MatrixParam;
import javax.ws.rs.HeaderParam;
import javax.ws.rs.CookieParam;
import javax.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestQuery;
import org.jboss.resteasy.reactive.RestPath;
import org.jboss.resteasy.reactive.RestForm;
import org.jboss.resteasy.reactive.RestHeader;
import org.jboss.resteasy.reactive.RestCookie;
import io.vertx.ext.web.RoutingContext;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathExpression;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

// === Vulnerable cases ===

// 1. @QueryParam -> string concat -> xpath.evaluate()
@Path("/v1")
class VulnQueryParamEval {
    @GET
    public NodeList search(@QueryParam("name") String name, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "/users/user[@name='" + name + "']";
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 2. @RestQuery (no args) -> xpath.evaluate()
@Path("/v2")
class VulnRestQueryEval {
    @GET
    public NodeList find(@RestQuery String filter, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "//item[contains(text(),'" + filter + "')]";
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 3. @PathParam -> xpath.compile()
@Path("/v3/{id}")
class VulnPathParamCompile {
    @GET
    public NodeList get(@PathParam("id") String id, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "/records/record[@id='" + id + "']";
        // ruleid: xpath-injection
        XPathExpression compiled = xpath.compile(expr);
        // ruleid: xpath-injection
        return (NodeList) compiled.evaluate(doc, XPathConstants.NODESET);
    }
}

// 4. @FormParam -> xpath.evaluate()
@Path("/v4")
class VulnFormParamEval {
    @POST
    public NodeList query(@FormParam("query") String query, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(query, doc, XPathConstants.NODESET);
    }
}

// 5. RoutingContext -> xpath.evaluate()
class VulnRoutingCtxEval {
    void handle(RoutingContext ctx) throws Exception {
        String param = ctx.request().getParam("xpath");
        XPath xpath = XPathFactory.newInstance().newXPath();
        Document doc = null;
        String expr = "/data/" + param;
        // ruleid: xpath-injection
        xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 6. @HeaderParam -> xpath.evaluate()
@Path("/v6")
class VulnHeaderParamEval {
    @GET
    public NodeList search(@HeaderParam("X-Query") String xquery, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "//" + xquery;
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 7. StringBuilder propagation
@Path("/v7")
class VulnStringBuilderEval {
    @GET
    public NodeList search(@QueryParam("field") String field, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        StringBuilder sb = new StringBuilder("/root/");
        sb.append(field);
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(sb.toString(), doc, XPathConstants.NODESET);
    }
}

// 8. String.format propagation
@Path("/v8")
class VulnStringFormatEval {
    @GET
    public NodeList search(@RestQuery String value, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = String.format("/items/item[@val='%s']", value);
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 9. @RestQuery with explicit name arg -> xpath.evaluate()
@Path("/v9")
class VulnRestQueryExplicitName {
    @GET
    public NodeList find(@RestQuery("filter") String filter, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "//item[@val='" + filter + "']";
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 10. Jakarta EE namespace (@jakarta.ws.rs.QueryParam)
@Path("/v10")
class VulnJakartaQueryParam {
    @GET
    public NodeList search(@jakarta.ws.rs.QueryParam("q") String q, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "/users/user[@name='" + q + "']";
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 11. @CookieParam -> xpath.evaluate()
@Path("/v11")
class VulnCookieParamEval {
    @GET
    public NodeList search(@CookieParam("filter") String filter, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "//item[@val='" + filter + "']";
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 12. @MatrixParam -> xpath.evaluate()
@Path("/v12")
class VulnMatrixParamEval {
    @GET
    public NodeList search(@MatrixParam("q") String q, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "/data[@q='" + q + "']";
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 13. @RestCookie -> xpath.evaluate()
@Path("/v13")
class VulnRestCookieEval {
    @GET
    public NodeList search(@RestCookie String sessionFilter, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "//session[@filter='" + sessionFilter + "']";
        // ruleid: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// === Safe cases ===

// 14. Hardcoded XPath expression
@Path("/s1")
class SafeHardcodedExpr {
    @GET
    public NodeList list(@QueryParam("unused") String unused, Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ok: xpath-injection
        return (NodeList) xpath.evaluate("/users/user", doc, XPathConstants.NODESET);
    }
}

// 15. Integer.parseInt sanitizer
@Path("/s2")
class SafeIntParsed {
    @GET
    public NodeList get(@QueryParam("id") String id, Document doc) throws Exception {
        int numericId = Integer.parseInt(id);
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "/records/record[@id='" + numericId + "']";
        // ok: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 16. No user input - internal method
class SafeInternalExpr {
    void process(Document doc) throws Exception {
        String expr = "/config/setting[@name='timeout']";
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ok: xpath-injection
        xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}

// 17. Hardcoded compile
@Path("/s4")
class SafeCompileHardcoded {
    @GET
    public NodeList list(Document doc) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ok: xpath-injection
        XPathExpression compiled = xpath.compile("/items/item");
        return (NodeList) compiled.evaluate(doc, XPathConstants.NODESET);
    }
}

// 18. Long.parseLong sanitizer
@Path("/s5")
class SafeLongParsed {
    @GET
    public NodeList get(@QueryParam("id") String id, Document doc) throws Exception {
        long numericId = Long.parseLong(id);
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "/records/record[@id='" + numericId + "']";
        // ok: xpath-injection
        return (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);
    }
}
