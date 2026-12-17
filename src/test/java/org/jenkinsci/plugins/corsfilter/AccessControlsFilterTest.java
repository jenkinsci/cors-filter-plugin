package org.jenkinsci.plugins.corsfilter;

import org.htmlunit.html.HtmlPage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Test CORS Filter
 *
 * @author Udaypal Aarkoti
 * @author Steven Christou
 */
@WithJenkins
public class AccessControlsFilterTest {

    AccessControlsFilter.DescriptorImpl descriptor;
    JenkinsRule rule;

    @BeforeEach
    public void setUp(JenkinsRule r) throws Exception {
        AccessControlsFilter.init();
        descriptor = AccessControlsFilter.DESCRIPTOR;
        rule = r;
    }

    @AfterEach
    public void tearDown() throws Exception {
        descriptor.setAllowedOrigins(null);
        descriptor.setAllowCredentials(false);
        descriptor.setEnabled(false);
        descriptor.setAllowedMethods(null);
        descriptor.setAllowedHeaders(null);
        descriptor.setExposedHeaders(null);
        descriptor.setMaxAge(null);
    }

    private void configure(String allowedOrigins, boolean allowCredentials) {
        descriptor.setAllowedMethods("GET, OPTIONS");
        descriptor.setAllowedOrigins(allowedOrigins);
        descriptor.setAllowCredentials(allowCredentials);
        descriptor.setAllowedHeaders("X-Requested-With");
        descriptor.setExposedHeaders("X-Requested-With");
        descriptor.setMaxAge("999");
        descriptor.setEnabled(true);
        descriptor.reloadAllowedOriginsList();
    }

    private HtmlPage getPageWithOrigin(String origin) throws Exception {
        JenkinsRule.WebClient client = rule.createWebClient();
        client.addRequestHeader("Origin", origin);
        return client.goTo("");
    }

    private static String getHeader(HtmlPage page, String name) {
        return page.getWebResponse().getResponseHeaderValue(name);
    }

    private static void assertVaryOrigin(HtmlPage page) {
        assertTrue(page.getWebResponse().getResponseHeaders().stream()
                        .anyMatch(header -> "Vary".equalsIgnoreCase(header.getName())
                                && header.getValue().contains("Origin")),
                "Expected Vary header to contain Origin, got: " + page.getWebResponse().getResponseHeaders());
    }

    @Test
    public void testAllowCredentialsForExplicitOrigin() throws Exception {
        configure("http://localhost:9000", true);

        HtmlPage htmlPage = getPageWithOrigin("http://localhost:9000");

        assertEquals("true", getHeader(htmlPage, "Access-Control-Allow-Credentials"));
        assertEquals("http://localhost:9000", getHeader(htmlPage, "Access-Control-Allow-Origin"));
        assertEquals("X-Requested-With", getHeader(htmlPage, "Access-Control-Allow-Headers"));
        assertEquals("X-Requested-With", getHeader(htmlPage, "Access-Control-Expose-Headers"));
        assertEquals("999", getHeader(htmlPage, "Access-Control-Max-Age"));
        assertVaryOrigin(htmlPage);
    }

    @Test
    public void testExplicitOriginWithoutCredentialsByDefault() throws Exception {
        configure("http://localhost:9000, http://localhost:8080", false);

        HtmlPage htmlPage = getPageWithOrigin("http://localhost:9000");

        assertNull(getHeader(htmlPage, "Access-Control-Allow-Credentials"));
        assertEquals("http://localhost:9000", getHeader(htmlPage, "Access-Control-Allow-Origin"));
        assertEquals("X-Requested-With", getHeader(htmlPage, "Access-Control-Allow-Headers"));
        assertEquals("X-Requested-With", getHeader(htmlPage, "Access-Control-Expose-Headers"));
        assertEquals("999", getHeader(htmlPage, "Access-Control-Max-Age"));
        assertVaryOrigin(htmlPage);
    }

    @Test
    public void testWildcardDoesNotReflectOriginOrSendCredentials() throws Exception {
        configure("*", false);

        HtmlPage htmlPage = getPageWithOrigin("https://evil.example");

        assertEquals("*", getHeader(htmlPage, "Access-Control-Allow-Origin"));
        assertNull(getHeader(htmlPage, "Access-Control-Allow-Credentials"));
        assertVaryOrigin(htmlPage);
    }

    @Test
    public void testWildcardNeverSendsCredentialsEvenWhenAllowCredentialsEnabled() throws Exception {
        configure("*", true);

        for (String origin : List.of("https://evil.example", "null", "file://")) {
            HtmlPage htmlPage = getPageWithOrigin(origin);

            assertEquals("*", getHeader(htmlPage, "Access-Control-Allow-Origin"), "Unexpected allowed origin for: " + origin);
            assertNull(getHeader(htmlPage, "Access-Control-Allow-Credentials"), "Unexpected credentials header for: " + origin);
            assertVaryOrigin(htmlPage);
        }
    }

    @Test
    public void testDisallowedOriginReceivesNoCorsHeaders() throws Exception {
        configure("http://localhost:9000", true);

        HtmlPage htmlPage = getPageWithOrigin("https://evil.example");

        assertNull(getHeader(htmlPage, "Access-Control-Allow-Origin"));
        assertNull(getHeader(htmlPage, "Access-Control-Allow-Credentials"));
        assertVaryOrigin(htmlPage);
    }

}
