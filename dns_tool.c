# include <stdio.h> // printf() 
# include <stdint.h> // uint16_t
# include <string.h> // memset  
# include <arpa/inet.h> //  htons(), inet_addr()
# include <sys/socket.h> // socket(), sendto(), recvfrom()
# include <netinet/in.h> // struct sockaddr_in, IPPROTO_UDP
# include <unistd.h> // close()
# include <errno.h>  // errno
# include <sys/types.h>

struct dns_header {
  uint16_t id;
  uint16_t flags;
  uint16_t qdcount; 
  uint16_t ancount;
  uint16_t nscount;
  uint16_t arcount;
};

void build_header(uint8_t *buf) {
  struct dns_header *h = (struct dns_header *)buf;

  h->id = htons(0xAAAA);      // Transaction ID
  h->flags = htons(0x0100);  // Standard query, recursion desired
  h->qdcount = htons(1);     // One question
  h->ancount = 0;           // No answrs - This is a query
  h->nscount = 0;
  h->arcount = 0;
}

int encode_domain(uint8_t *buf, int offset, const char *domain) {
  int label_len_pos;
  int label_len = 0;

  label_len_pos = offset;
  offset++;

  for (int i = 0; domain[i] != '\0'; i++) {
    if (domain[i] == '.') {
      buf[label_len_pos] = label_len;

      label_len = 0;
      label_len_pos = offset;
      offset++;
    } else {
        buf[offset] = domain[i];
        offset++;
        label_len++;
    }
  }

  // The length for the final label 
  buf[label_len_pos] = label_len;
  
  // The null terminator - tells DNS the name is done
  buf[offset] = 0x00;
  offset++;


  // Now write QTYPE: A record = 0x0001
  buf[offset] = 0x00;
  buf[offset+1] = 0x01;
  offset += 2;
  
  // Now write QCLASS: IN = 0x0001
  buf[offset] = 0x00;
  buf[offset+1] = 0x01;
  offset += 2;

  return offset;   // caller needs to know where the packet ends
}

void parse_response(uint8_t *response, int recv_len) {
  struct dns_header *h = (struct dns_header *)response;
  uint8_t rcode = ntohs(h->flags) & 0x000F;

  if(rcode == 3) {
    printf("\nNXDOMAIN - domain does not exist.\n");
    return;
  }

  if (rcode != 0) {
    printf("\nDNS ERROR - RCODE %d\n", rcode);
    return;
  }



  int answers = ntohs(h->ancount); // ntohs = network to host 

  printf("\nParsing response - %d answer(s)\n", answers);

  if(answers == 0) {
    printf("No answres in response.\n");
    return;
  }

  int offset = 12;

  while(response[offset] != 0x00) {
    offset += response[offset] + 1;
  }
  offset++;
  offset += 4;

  printf("Answer section starts at offset: %d\n", offset);

  for(int i = 0; i < answers; i++) {
    if((response[offset] & 0xC0) == 0xC0) {
        offset += 2;
    } else {
        while(response[offset] != 0x00) {
          offset += response[offset] + 1;
      }
      offset++;
    }
  
    // Read QTYPE - are we looking at an A record?  
    uint16_t type = ntohs(*(uint16_t *)(response + offset));
    offset += 2;

    // Read CLASS - should be IN (1) , we'll skip past it
    uint16_t class = ntohs(*(uint16_t *)(response + offset));
    offset += 2;
    
    // Read TTL - 4 bytes
    uint32_t ttl = ntohl(*(uint32_t *)(response + offset));
    offset += 4;
    
    // Read RDLENGTH 
    uint16_t rdlength = ntohs(*(uint16_t *)(response + offset));
    offset += 2;
    
    // Now check: is this an A record (type 1) with 4 bytes of data?
    if(type == 1 && rdlength == 4) {
        struct in_addr addr;
        memcpy(&addr, response + offset, 4); // copy 4 bytes into the struct

      printf("Resolved IP: %s\n", inet_ntoa(addr));
      printf("TTL        : %u seconds\n", ttl);
    }
    offset += rdlength;
  }

}

int main(int argc, char *argv[]) {
  uint8_t packet[512];
  memset(packet, 0, sizeof(packet));

  build_header(packet);

  const char *domain = argc > 1 ? argv[1] : "google.com";

  int packet_len = encode_domain(packet, 12, domain);
  
  
  int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock < 0) {
    perror("socket failed");
    return 1;
  }

  printf("Socket opened: fd=%d\n", sock);
  
  struct timeval timeout;
  timeout.tv_sec = 5;      // 5 seconds
  timeout.tv_usec = 0;    // 0 microseconds
  
  if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) {
    perror("setsockopt failed");
    close(sock);
    return 1;
  }

  struct sockaddr_in dest;
  memset(&dest, 0, sizeof(dest));
  dest.sin_family = AF_INET;
  dest.sin_port = htons(53);
  dest.sin_addr.s_addr = inet_addr("8.8.8.8");

  // Send our packet
  
  int sent = sendto(sock, packet, packet_len, 0, (struct sockaddr *)&dest, sizeof(dest));

  if (sent < 0) {
    perror("sendto failed");
    close(sock);
    return 1;
  }

  printf("Sent %d bytes to 8.8.8.8:53\n", sent);

  // Buffer to receive the receive into
  uint8_t response[512];
  memset(response, 0 , sizeof(response));

  struct sockaddr_in sender;
  socklen_t sender_len = sizeof(sender);

  int recv_len = recvfrom(sock, response, sizeof(response), 0, (struct sockaddr *)&sender, &sender_len);

  if(recv_len < 0) {
    if (errno == EWOULDBLOCK || errno ==  EAGAIN) {
        printf("Request timed out - no response from server.\n");
    } else {
        perror("recvfrom failed");
    }
    close(sock);
    return 1; }

  printf("Received %d bytes from %s\n", recv_len, inet_ntoa(sender.sin_addr));

  printf("Raw response:\n");
  for(int i = 0; i < recv_len; i++) {
    printf("%02x ", response[i]);
    if(i == 11) printf("\n");
  }
  parse_response(response, recv_len);

  printf("\n");

  
 
  close(sock);
  return 0;

}


