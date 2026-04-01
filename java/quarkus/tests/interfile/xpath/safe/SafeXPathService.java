package interfile.xpath.safe;

import jakarta.enterprise.context.ApplicationScoped;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import javax.xml.xpath.XPathConstants;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

@ApplicationScoped
public class SafeXPathService {

    Document document;

    // Safe: hardcoded expression with sanitized integer
    public NodeList findById(int id) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "/records/record[@id='" + id + "']";
        return (NodeList) xpath.evaluate(expr, document, XPathConstants.NODESET);
    }
}
