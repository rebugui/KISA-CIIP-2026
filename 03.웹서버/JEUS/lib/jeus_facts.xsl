<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:str="http://exslt.org/strings">
  <xsl:output method="text" encoding="UTF-8"/>
  <xsl:param name="mode"/>
  <xsl:template name="display-field">
    <xsl:param name="value"/>
    <xsl:choose>
      <xsl:when test="function-available('str:replace')">
        <xsl:variable name="escaped" select="str:replace(string($value), '\', '\\')"/>
        <xsl:variable name="line" select="str:replace(str:replace(str:replace($escaped, '&#9;', '\t'), '&#10;', '\n'), '&#13;', '\r')"/>
        <xsl:value-of select="str:replace(str:replace(str:replace($line, '&#x85;', '\u0085'), '&#x2028;', '\u2028'), '&#x2029;', '\u2029')"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:value-of select="translate(string($value), '&#9;&#10;&#13;&#x85;&#x2028;&#x2029;', '      ')"/>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>
  <xsl:template name="invalid"><xsl:message terminate="yes">Unsupported descriptor</xsl:message></xsl:template>
  <xsl:template match="/">
    <xsl:variable name="r" select="local-name(/*)"/>
    <xsl:variable name="ns" select="namespace-uri(/*)"/>
    <xsl:if test="$ns != '' and $ns != 'http://www.tmaxsoft.com/xml/ns/jeus' and
        not(($r='web-app' or $r='web-fragment') and ($ns='http://java.sun.com/xml/ns/j2ee' or $ns='http://java.sun.com/xml/ns/javaee' or $ns='http://xmlns.jcp.org/xml/ns/javaee' or $ns='https://jakarta.ee/xml/ns/jakartaee'))">
      <xsl:call-template name="invalid"/>
    </xsl:if>
    <xsl:choose>
      <xsl:when test="$mode='accounts'">
        <xsl:if test="$r!='accounts' or count(/*/*[local-name()='users'])!=1 or
            //*[local-name()='users' or local-name()='user' or local-name()='name'][namespace-uri()!=$ns]">
          <xsl:call-template name="invalid"/>
        </xsl:if>
        <xsl:for-each select="/*/*[local-name()='users']/*[local-name()='user']">
          <xsl:variable name="name" select="*[local-name()='name']"/>
          <xsl:variable name="pw" select="*[local-name()='password']"/>
          <xsl:if test="count($name)!=1 or $name/* or not(normalize-space($name)) or normalize-space($name)!=string($name)">
            <xsl:call-template name="invalid"/>
          </xsl:if>
          <xsl:value-of select="$name"/><xsl:text>&#9;</xsl:text>
          <xsl:choose>
            <xsl:when test="count($pw)!=1 or $pw/* or namespace-uri($pw)!=$ns">UNKNOWN</xsl:when>
            <xsl:when test="starts-with(normalize-space($pw),'{')">
              <!-- Only the algorithm and base64 shape are used downstream. Never emit a stored credential. -->
              <xsl:variable name="value" select="normalize-space($pw)"/>
              <xsl:variable name="payload" select="substring-after($value,'}')"/>
              <xsl:value-of select="substring-before(substring-after($value,'{'),'}')"/>
              <xsl:text>:</xsl:text><xsl:value-of select="string-length($payload)"/>
              <xsl:text>:</xsl:text><xsl:value-of select="string-length($payload)-string-length(translate($payload,'=',''))"/>
              <xsl:text>:</xsl:text><xsl:value-of select="string-length(translate($payload,'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=',''))=0"/>
              <xsl:text>:</xsl:text><xsl:value-of select="not(contains(translate(substring-after($payload,'='),'=',''),'=')) and not(string-length(translate(substring-after($payload,'='),'=','')))"/>
              <xsl:text>:</xsl:text>
              <xsl:choose>
                <xsl:when test="substring($payload,string-length($payload)-1)='=='"><xsl:value-of select="contains('AQgw',substring($payload,string-length($payload)-2,1))"/></xsl:when>
                <xsl:when test="substring($payload,string-length($payload))='='"><xsl:value-of select="contains('AEIMQUYcgkosw048',substring($payload,string-length($payload)-1,1))"/></xsl:when>
                <xsl:otherwise>true</xsl:otherwise>
              </xsl:choose>
            </xsl:when>
            <xsl:when test="starts-with(normalize-space($pw),'$')">UNKNOWN</xsl:when>
            <xsl:otherwise>WEAK</xsl:otherwise>
          </xsl:choose><xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='index' or $mode='alias'">
        <xsl:if test="$r!='jeus-web-dd'"><xsl:call-template name="invalid"/></xsl:if>
        <xsl:choose>
          <xsl:when test="$mode='index'">
            <xsl:variable name="element" select="/*/*[local-name()='allow-indexing']"/>
            <xsl:if test="count($element)>1 or $element[namespace-uri()!=$ns or @*] or
              $element[* and text()[normalize-space(.)!='']] or
              $element/*[local-name()!='directory' or namespace-uri()!=$ns or * or @* or not(starts-with(normalize-space(.),'/')) or substring(normalize-space(.),string-length(normalize-space(.)))!='/'] or
              $element[not(*) and normalize-space(.)!='' and normalize-space(.)!='true' and normalize-space(.)!='false']">
              <xsl:call-template name="invalid"/>
            </xsl:if>
            <xsl:value-of select="number(boolean($element/*) or normalize-space($element)='true')"/>
          </xsl:when>
          <xsl:otherwise>
            <xsl:variable name="group" select="/*/*[local-name()='aliasing']"/>
            <xsl:variable name="aliases" select="$group/*[local-name()='alias']"/>
            <xsl:if test="count($group)>1 or count(//*[local-name()='aliasing'])!=count($group) or
              /*/*[local-name()='alias' or local-name()='alias-name' or local-name()='real-path'] or $group/*[local-name()!='alias'] or
              ($group|$aliases)/text()[normalize-space(.)!=''] or
              $aliases[count(*[local-name()='alias-name'])!=1 or count(*[local-name()='real-path'])!=1 or count(*)!=2] or
              $aliases/*[*] or
              $aliases[not(starts-with(normalize-space(*[local-name()='alias-name']),'/')) or not(normalize-space(*[local-name()='real-path']))] or
              //*[local-name()='aliasing' or local-name()='alias' or local-name()='alias-name' or local-name()='real-path'][namespace-uri()!=$ns]">
              <xsl:call-template name="invalid"/>
            </xsl:if>
            <xsl:value-of select="number(boolean($aliases))"/>
            <xsl:for-each select="$aliases">
              <xsl:text>&#10;  - 별칭: </xsl:text>
              <xsl:call-template name="display-field"><xsl:with-param name="value" select="*[local-name()='alias-name']"/></xsl:call-template>
              <xsl:text> → 실제 경로: </xsl:text>
              <xsl:call-template name="display-field"><xsl:with-param name="value" select="*[local-name()='real-path']"/></xsl:call-template>
            </xsl:for-each>
          </xsl:otherwise>
        </xsl:choose>
      </xsl:when>
      <xsl:when test="$mode='proxy'">
        <xsl:if test="$r!='web-app'"><xsl:call-template name="invalid"/></xsl:if>
        <xsl:variable name="proxies" select="/*/*[local-name()='servlet' and namespace-uri()=$ns]/*[local-name()='servlet-class' and namespace-uri()=$ns and contains(translate(.,'PROXY','proxy'),'proxy')]"/>
        <xsl:value-of select="count($proxies)"/>
        <xsl:for-each select="$proxies">
          <xsl:text>&#10;  - 프록시 후보 서블릿: </xsl:text>
          <xsl:call-template name="display-field"><xsl:with-param name="value" select="../*[local-name()='servlet-name' and namespace-uri()=$ns]"/></xsl:call-template>
          <xsl:text>, 클래스: </xsl:text>
          <xsl:call-template name="display-field"><xsl:with-param name="value" select="."/></xsl:call-template>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='mappings'">
        <xsl:if test="not($r='web-app' or $r='web-fragment') or
          //*[local-name()='servlet-mapping' or local-name()='servlet-name' or local-name()='url-pattern'][namespace-uri()!=$ns]"><xsl:call-template name="invalid"/></xsl:if>
        <xsl:for-each select="/*/*[local-name()='servlet-mapping']">
          <xsl:variable name="name" select="*[local-name()='servlet-name']"/>
          <xsl:variable name="patterns" select="*[local-name()='url-pattern']"/>
          <xsl:if test="count($name)!=1 or not(normalize-space($name)) or $name/* or not($patterns) or
            $patterns[* or (normalize-space(.)!='' and not(starts-with(normalize-space(.),'/')) and not(starts-with(normalize-space(.),'*.')))]"><xsl:call-template name="invalid"/></xsl:if>
          <xsl:for-each select="$patterns"><xsl:value-of select="normalize-space($name)"/><xsl:text>&#9;</xsl:text><xsl:value-of select="normalize-space(.)"/><xsl:text>&#10;</xsl:text></xsl:for-each>
        </xsl:for-each>
      </xsl:when>
<xsl:when test="$mode='limits'">
        <xsl:text>ROOT&#9;</xsl:text><xsl:value-of select="$r"/><xsl:text>&#9;</xsl:text><xsl:value-of select="$ns"/><xsl:text>&#10;</xsl:text>
        <xsl:for-each select="/*/*[local-name()='servlet' and namespace-uri()=namespace-uri(/*)]/*[local-name()='multipart-config' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>LIMIT</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="count(*[local-name()='max-file-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='max-file-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="count(*[local-name()='max-request-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='max-request-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='root'"><xsl:value-of select="$r"/></xsl:when>
      <xsl:when test="$mode='data'">
        <xsl:if test="not($r='domain' or $r='jeus-web-dd')"><xsl:call-template name="invalid"/></xsl:if>
        <xsl:variable name="parents" select="/*[$r='jeus-web-dd'] | /*[$r='domain']/*[local-name()='resources']"/>
        <xsl:if test="$parents[namespace-uri()!=$ns]"><xsl:call-template name="invalid"/></xsl:if>
        <xsl:for-each select="$parents/*[local-name()='data-source' or local-name()='datasource' or local-name()='cluster-data-source']">
          <xsl:variable name="definitions" select="*[local-name()='database' or local-name()='cluster-ds']"/>
          <xsl:if test="namespace-uri()!=$ns or $definitions[namespace-uri()!=$ns] or
            ($definitions and count($definitions)!=count(*))"><xsl:call-template name="invalid"/></xsl:if>
          <xsl:for-each select="$definitions | self::*[not($definitions) and (* or normalize-space(.) or local-name()!='data-source')]">
            <xsl:variable name="export" select="*[local-name()='export-name']"/>
            <xsl:variable name="jndi" select="*[local-name()='jndi-name']"/>
            <xsl:variable name="id" select="*[local-name()='data-source-id']"/>
            <xsl:if test="count($export)>1 or count($jndi)>1 or count($id)>1 or
              ($export|$jndi|$id)[namespace-uri()!=$ns or *]"><xsl:call-template name="invalid"/></xsl:if>
            <xsl:text>D&#9;</xsl:text><xsl:choose>
              <xsl:when test="normalize-space($export)"><xsl:value-of select="normalize-space($export)"/></xsl:when>
              <xsl:when test="normalize-space($jndi)"><xsl:value-of select="normalize-space($jndi)"/></xsl:when>
              <xsl:when test="normalize-space($id)"><xsl:value-of select="normalize-space($id)"/></xsl:when>
              <xsl:otherwise><xsl:call-template name="invalid"/></xsl:otherwise>
            </xsl:choose><xsl:text>&#10;</xsl:text>
          </xsl:for-each>
        </xsl:for-each>
        <xsl:for-each select="/*[$r='jeus-web-dd']/*[local-name()='res-ref' or local-name()='res-env-ref']">
          <xsl:variable name="bindings" select="*[local-name()='jndi-info']"/>
          <xsl:choose>
            <xsl:when test="namespace-uri()!=$ns or not($bindings) or $bindings[namespace-uri()!=$ns]">
              <xsl:text>P&#10;</xsl:text>
            </xsl:when>
            <xsl:otherwise>
              <xsl:for-each select="$bindings">
                <xsl:variable name="logical" select="*[local-name()='ref-name']"/>
                <xsl:variable name="export" select="*[local-name()='export-name']"/>
                <xsl:choose>
                  <xsl:when test="count($logical)>1 or count($export)>1 or ($logical|$export)[namespace-uri()!=$ns or *] or
                    not(normalize-space($logical) or normalize-space($export))"><xsl:text>P&#10;</xsl:text></xsl:when>
                  <xsl:otherwise><xsl:text>B&#9;</xsl:text><xsl:value-of select="normalize-space($logical)"/><xsl:text>&#9;</xsl:text><xsl:value-of select="normalize-space($export)"/><xsl:text>&#10;</xsl:text></xsl:otherwise>
                </xsl:choose>
              </xsl:for-each>
            </xsl:otherwise>
          </xsl:choose>
        </xsl:for-each>
      </xsl:when>
      <xsl:otherwise><xsl:call-template name="invalid"/></xsl:otherwise>
    </xsl:choose>
  </xsl:template>
</xsl:stylesheet>
