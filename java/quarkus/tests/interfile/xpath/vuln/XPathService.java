package interfile.xpath.vuln;

import jakarta.enterprise.context.ApplicationScoped;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import javax.xml.xpath.XPathConstants;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

@ApplicationScoped
public class XPathService {

    Document document;

    // Sink: tainted expression passed directly to xpath.evaluate()
    public NodeList queryDocument(String expression) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        return (NodeList) xpath.evaluate(expression, document, XPathConstants.NODESET);
    }
}
